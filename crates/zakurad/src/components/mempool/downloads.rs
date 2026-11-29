//! Transaction downloader and verifier.
//!
//! The main struct [`Downloads`] allows downloading and verifying transactions.
//! It is used by the mempool to get transactions into it. It is also able to
//! just verify transactions that were directly pushed.
//!
//! The verification itself is done by the [`zakura_consensus`] crate.
//!
//! Verified transactions are returned to the caller in [`Downloads::poll_next`].
//! This is in contrast to the block downloader and verifiers which don't
//! return anything and forward the verified blocks to the state themselves.
//!
//! # Correctness
//!
//! The mempool downloader doesn't send verified transactions to the [`Mempool`]
//! service. So Zebra must spawn a task that regularly polls the downloader for
//! ready transactions. (To ensure that transactions propagate across the entire
//! network in each 75s block interval, the polling interval should be around
//! 5-10 seconds.)
//!
//! Polling the downloader from [`Mempool::poll_ready`] is not sufficient.
//! [`Service::poll_ready`] is only called when there is a service request.
//! But we want to download and gossip transactions,
//! even when there are no other service requests.
//!
//! Each task sends its result before it signals the shared verification
//! [`Notify`], so a mempool request sent after that signal can drain the
//! result. If Tokio's cooperative budget stops a drain while results are still
//! queued, the downloader signals again. The queue checker waits on this
//! signal, so verified transactions reach the mempool without waiting for its
//! periodic check.
//!
//! [`Mempool`]: super::Mempool
//! [`Mempool::poll_ready`]: super::Mempool::poll_ready
use std::{
    collections::{HashMap, HashSet},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::{Duration, Instant},
};

use futures::{
    future::TryFutureExt,
    ready,
    stream::{FuturesUnordered, Stream},
    FutureExt,
};
use pin_project::{pin_project, pinned_drop};
use thiserror::Error;
use tokio::{
    sync::{mpsc, oneshot, Notify},
    task::JoinHandle,
};
use tower::{Service, ServiceExt};
use tracing::Instrument;

use zakura_chain::{
    block::Height,
    parameters::NetworkUpgrade,
    transaction::{self, UnminedTxId, VerifiedUnminedTx},
    transparent,
};
use zakura_consensus::transaction as tx;
use zakura_network::{self as zn, PeerSocketAddr};
use zakura_node_services::mempool::{Gossip, QueueSource};
use zakura_state::{self as zs, CloneError};

use crate::components::{
    mempool::crawler::RATE_LIMIT_DELAY,
    sync::{BLOCK_DOWNLOAD_TIMEOUT, BLOCK_VERIFY_TIMEOUT},
};

use super::{
    peer_cooldown::PeerCooldowns, queue_source_log_label, storage::NonStandardTransactionError,
    MempoolError,
};

type BoxError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// The result a download and verify task sends to [`Downloads`].
type TaskResult = Result<
    Result<
        (
            VerifiedUnminedTx,
            Vec<transparent::OutPoint>,
            Option<Height>,
            Option<oneshot::Sender<Result<(), BoxError>>>,
        ),
        Box<(TransactionDownloadVerifyError, UnminedTxId)>,
    >,
    (UnminedTxId, tokio::time::error::Elapsed),
>;

fn peer_source_from_queue_source(source: &QueueSource) -> Option<zn::PeerSource> {
    match source {
        QueueSource::LegacySocket(addr) => Some(zn::PeerSource::LegacySocket((*addr).into())),
        QueueSource::Zakura(peer_id) => zn::zakura::ZakuraPeerId::new(peer_id.clone())
            .ok()
            .map(zn::PeerSource::Zakura),
    }
}

/// The reject reason of a Yugen leaf over the leaf byte cap.
fn kogany_yugen_leaf_pool_full() -> &'static str {
    #[cfg(feature = "yugen")]
    return kogany_yugen::relay::LEAF_POOL_FULL;
    #[cfg(not(feature = "yugen"))]
    "yugen-leaf-pool-full"
}

/// The reject reason of a Yugen candidate deferred by its peer's back-off or the budget.
fn kogany_yugen_deferred() -> &'static str {
    #[cfg(feature = "yugen")]
    return kogany_yugen::relay::VERIFY_DEFERRED;
    #[cfg(not(feature = "yugen"))]
    "yugen-verify-deferred"
}

/// Returns the peer address to attribute a peer-pushed transaction's verification
/// failure to, for the mempool's peer cooldowns.
///
/// Only legacy-socket peers carry a routable [`PeerSocketAddr`], whose IP address
/// keys the cooldowns. Zakura peers yield `None`, matching the advertised-download
/// path, which also delivers Zakura-served transactions with no advertiser address
/// (see `legacy_gossip.rs`).
fn advertiser_addr_from_queue_source(source: &QueueSource) -> Option<PeerSocketAddr> {
    match source {
        QueueSource::LegacySocket(addr) => Some(PeerSocketAddr::from(*addr)),
        QueueSource::Zakura(_) => None,
    }
}

/// Controls how long we wait for a transaction download request to complete.
///
/// This is currently equal to [`BLOCK_DOWNLOAD_TIMEOUT`] for
/// consistency, even though parts of the rationale used for defining the value
/// don't apply here (e.g. we can drop transactions hashes when the queue is full).
pub(crate) const TRANSACTION_DOWNLOAD_TIMEOUT: Duration = BLOCK_DOWNLOAD_TIMEOUT;

/// Controls how long we wait for a transaction verify request to complete.
///
/// This is currently equal to [`BLOCK_VERIFY_TIMEOUT`] for
/// consistency.
///
/// This timeout may lead to denial of service, which will be handled in
/// [#2694](https://github.com/ZcashFoundation/zebra/issues/2694)
pub(crate) const TRANSACTION_VERIFY_TIMEOUT: Duration = BLOCK_VERIFY_TIMEOUT;

/// The maximum number of concurrent inbound download and verify tasks.
///
/// We expect the mempool crawler to download and verify most mempool transactions, so this bound
/// can be small. But it should be at least the default `network.peerset_initial_target_size` config,
/// to avoid disconnecting peers on startup.
///
/// ## Security
///
/// We use a small concurrency limit, to prevent memory denial-of-service
/// attacks.
///
/// The maximum transaction size is 2 million bytes. A deserialized malicious
/// transaction with ~225_000 transparent outputs can take up 9MB of RAM.
/// (See #1880 for more details.)
///
/// Malicious transactions will eventually timeout or fail validation.
/// Once validation fails, the transaction is dropped, and its memory is deallocated.
///
/// Since Zebra keeps an `inv` index, inbound downloads for malicious transactions
/// will be directed to the malicious node that originally gossiped the hash.
/// Therefore, this attack can be carried out by a single malicious node.
//
// TODO: replace with the configured value of network.peerset_initial_target_size
pub const MAX_INBOUND_CONCURRENCY: usize = 500;

/// The maximum number of concurrent inbound download tasks attributable to a
/// single advertising peer.
///
/// Caps how many slots of [`MAX_INBOUND_CONCURRENCY`] one peer's `Inv`
/// advertisements can occupy, so a single peer cannot saturate the global
/// queue with fake txids and deny gossip-path mempool admission for honest
/// peers. See `GHSA-4fc2-h7jh-287c`. Crawler-driven and locally-pushed
/// transactions have no source peer and are not counted against the cap.
pub const MAX_INBOUND_CONCURRENCY_PER_PEER: usize = 5;

/// kogany (F-S5-16): the most inv-announced transaction ids one peer may have waiting for a
/// download slot after [`MAX_INBOUND_CONCURRENCY_PER_PEER`] refused them.
///
/// ycashd keeps every announced id in its per-peer request queue (`mapAskFor`), so a burst of
/// announcements is fully downloaded; Zakura dropped the ids past the per-peer cap, and neither
/// side announced them again (a burst of 7 `z_sendmany` transactions lost 2). The cap stays
/// (`GHSA-4fc2-h7jh-287c`); the refused ids wait here, bounded, and are queued again as the
/// peer's slots free.
#[cfg(feature = "ycash")]
pub const MAX_DEFERRED_PER_PEER: usize = 100;

/// kogany (F-S5-16): the most deferred ids across all peers ([`MAX_DEFERRED_PER_PEER`]).
#[cfg(feature = "ycash")]
pub const MAX_DEFERRED: usize = MAX_INBOUND_CONCURRENCY;

/// Ycash: how long a download waits before re-requesting an announced id after a `notfound`.
#[cfg(feature = "ycash")]
pub const NOTFOUND_RETRY_DELAY: Duration = Duration::from_secs(1);

/// Ycash: whether a download failed because the peer answered `notfound`.
#[cfg(feature = "ycash")]
fn is_not_found_response(error: &BoxError) -> bool {
    error
        .downcast_ref::<zn::SharedPeerError>()
        .and_then(zn::SharedPeerError::not_found_class)
        == Some(zn::NotFoundClass::Response)
}

/// A marker struct for the oneshot channels which cancel a pending download and verify.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
struct CancelDownloadAndVerify;

/// Errors that can occur while downloading and verifying a transaction.
#[derive(Error, Debug, Clone)]
#[allow(dead_code)]
pub enum TransactionDownloadVerifyError {
    #[error("transaction is already in state")]
    InState,

    #[error("error in state service: {0}")]
    StateError(#[source] CloneError),

    #[error("error downloading transaction: {0}")]
    DownloadFailed(#[source] CloneError),

    #[error("transaction download / verification was cancelled")]
    Cancelled,

    #[error("transaction did not pass mempool policy: {0}")]
    PolicyRejected(#[source] NonStandardTransactionError),

    #[error("transaction did not pass consensus validation: {error}")]
    Invalid {
        error: zakura_consensus::error::TransactionError,
        advertiser_addr: Option<PeerSocketAddr>,
        tip_height: Option<Height>,
        /// The version of the transaction that failed verification.
        transaction_version: u32,
        /// The network upgrade that the transaction declares in its consensus
        /// branch ID, if any.
        transaction_network_upgrade: Option<NetworkUpgrade>,
        /// True if the mempool queued this verification again after a chain tip
        /// reset. The peer relayed the transaction before the reset.
        retried_after_tip_reset: bool,
    },

    #[error("transaction was served by a peer in a transaction cooldown")]
    PeerCoolingDown,
}

impl TransactionDownloadVerifyError {
    /// Returns a bounded metric label, excluding nested errors and transaction details.
    pub(super) fn metric_label(&self) -> &'static str {
        match self {
            Self::InState => "in_state",
            Self::StateError(_) => "state_error",
            Self::DownloadFailed(_) => "download_failed",
            Self::Cancelled => "cancelled",
            Self::PolicyRejected(_) => "policy_rejected",
            Self::Invalid { .. } => "invalid",
            Self::PeerCoolingDown => "peer_cooling_down",
        }
    }
}

/// Represents a [`Stream`] of download and verification tasks.
#[pin_project(PinnedDrop)]
#[derive(Debug)]
pub struct Downloads<ZN, ZV, ZS>
where
    ZN: Service<zn::Request, Response = zn::Response, Error = BoxError> + Send + Clone + 'static,
    ZN::Future: Send,
    ZV: Service<tx::Request, Response = tx::Response, Error = BoxError> + Send + Clone + 'static,
    ZV::Future: Send,
    ZS: Service<zs::ReadRequest, Response = zs::ReadResponse, Error = BoxError>
        + Send
        + Clone
        + 'static,
    ZS::Future: Send,
{
    // Services
    /// A service that forwards requests to connected peers, and returns their
    /// responses.
    network: ZN,

    /// A service that verifies downloaded transactions.
    verifier: ZV,

    /// A service that reads cached blockchain state.
    state: ZS,

    /// Whether legacy peer address labels in logs are unredacted.
    expose_peer_addresses: bool,

    /// The maximum serialized size of a transaction accepted into the mempool.
    max_transaction_bytes: u64,

    /// Peers whose transactions are not verified, shared with the mempool.
    peer_cooldowns: PeerCooldowns,

    /// Signalled after each download and verify task sends its result, and
    /// again when a drain yields with results still queued.
    verification_finished: Arc<Notify>,

    // Internal downloads state
    /// Pending transaction download and verify tasks, polled to propagate panics.
    #[pin]
    pending: FuturesUnordered<JoinHandle<()>>,

    /// Sends task results to [`Self::results`]. Replaced by [`Self::cancel_all`],
    /// so cancelled tasks can't deliver results.
    results_tx: mpsc::UnboundedSender<TaskResult>,

    /// Results of finished tasks, in completion order.
    results: mpsc::UnboundedReceiver<TaskResult>,

    /// The number of queued tasks whose results have not been returned yet.
    in_flight: usize,

    /// A list of channels that can be used to cancel pending transaction
    /// download and verify tasks. Each entry also stores the corresponding
    /// gossip request and the announcing peer (when known), so completion can
    /// release the per-peer slot by `UnminedTxId` lookup.
    cancel_handles: HashMap<
        UnminedTxId,
        (
            oneshot::Sender<CancelDownloadAndVerify>,
            Gossip,
            Option<QueueSource>,
        ),
    >,

    /// The number of currently in-flight download tasks per advertising peer.
    ///
    /// Invariant: a peer is present here iff some entry in [`Self::cancel_handles`]
    /// has it as the third tuple element. Enforces
    /// [`MAX_INBOUND_CONCURRENCY_PER_PEER`]. See `GHSA-4fc2-h7jh-287c`.
    pending_per_peer: HashMap<QueueSource, usize>,

    /// kogany (W9-a/F-6): each task whose verification fails on the tip's state sends the
    /// transaction here before its result, so the mempool can verify it again
    /// ([`super::state_retry`]). Replaced by [`Self::cancel_all`], like [`Self::results_tx`].
    #[cfg(feature = "ycash")]
    state_failures_tx: mpsc::UnboundedSender<super::state_retry::Retry>,

    /// Receives [`Self::state_failures_tx`]'s transactions.
    #[cfg(feature = "ycash")]
    state_failures: mpsc::UnboundedReceiver<super::state_retry::Retry>,

    /// kogany (F-S5-16): inv-announced ids the per-peer cap refused, oldest first, with their
    /// announcing peer ([`MAX_DEFERRED_PER_PEER`]).
    #[cfg(feature = "ycash")]
    deferred: std::collections::VecDeque<(UnminedTxId, QueueSource)>,

    /// kogany (Yugen M5, Y9): the relaying peers' Yugen back-offs (ycashd
    /// `nYugenRefusedUntil`), shared by the download tasks.
    #[cfg(feature = "yugen")]
    yugen_backoff: Arc<std::sync::Mutex<kogany_yugen::relay::BackoffTable<std::net::IpAddr>>>,

    /// kogany (Yugen, mempool policy): the storage's pooled leaf bytes, read before a leaf is
    /// verified, so a full leaf pool costs no proof verification (ycashd checks the cap before
    /// the inputs and proofs). The storage checks again when it inserts.
    #[cfg(feature = "yugen")]
    yugen_leaf_bytes: Arc<std::sync::atomic::AtomicU64>,
}

impl<ZN, ZV, ZS> Stream for Downloads<ZN, ZV, ZS>
where
    ZN: Service<zn::Request, Response = zn::Response, Error = BoxError> + Send + Clone + 'static,
    ZN::Future: Send,
    ZV: Service<tx::Request, Response = tx::Response, Error = BoxError> + Send + Clone + 'static,
    ZV::Future: Send,
    ZS: Service<zs::ReadRequest, Response = zs::ReadResponse, Error = BoxError>
        + Send
        + Clone
        + 'static,
    ZS::Future: Send,
{
    type Item = Result<
        Result<
            (
                VerifiedUnminedTx,
                Vec<transparent::OutPoint>,
                Option<Height>,
                Option<oneshot::Sender<Result<(), BoxError>>>,
            ),
            Box<(UnminedTxId, TransactionDownloadVerifyError)>,
        >,
        (UnminedTxId, tokio::time::error::Elapsed),
    >;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context) -> Poll<Option<Self::Item>> {
        let mut this = self.project();

        // Results arrive on their own channel; the handles only propagate panics.
        while let Poll::Ready(Some(join_result)) = this.pending.as_mut().poll_next(cx) {
            join_result.expect("transaction download and verify tasks must not panic");
        }

        // CORRECTNESS
        //
        // The current task is scheduled for wakeup every time we return `Poll::Pending`.
        //
        // Tokio's cooperative budget can return `Pending` while results are still
        // queued. The mempool only drains results when it receives a request, and
        // `Notify` coalesces signals, so signal again rather than leaving those
        // results for the queue checker's periodic fallback.
        let result = this.results.poll_recv(cx);
        if result.is_pending() && !this.results.is_empty() {
            this.verification_finished.notify_one();
        }

        let item = if let Some(result) = ready!(result) {
            *this.in_flight = this.in_flight.checked_sub(1).expect(
                "each result belongs to an in-flight task, because cancel_all replaces the channel",
            );
            let (result, completed_txid) = match result {
                Ok(Ok((tx, spent_mempool_outpoints, tip_height, rsp_tx))) => {
                    let hash = tx.transaction.id();
                    (
                        Ok(Ok((tx, spent_mempool_outpoints, tip_height, rsp_tx))),
                        Some(hash),
                    )
                }
                Ok(Err(boxed_err)) => {
                    let (e, hash) = *boxed_err;
                    (Ok(Err(Box::new((hash, e)))), Some(hash))
                }
                Err((txid, elapsed)) => {
                    // Remove the cancel handle so the spawned task's queued `Gossip`
                    // doesn't stay resident in `cancel_handles` after a verification
                    // timeout. Without this, a peer that gets each transaction to
                    // hit `RATE_LIMIT_DELAY` can leak ~2 MB per tx until OOM.
                    if let Some((_, _gossip, Some(source))) = this.cancel_handles.remove(&txid) {
                        Self::release_peer_slot(this.pending_per_peer, source);
                    }
                    (Err((txid, elapsed)), None)
                }
            };

            if let Some(hash) = completed_txid {
                if let Some((_, _gossip, Some(source))) = this.cancel_handles.remove(&hash) {
                    Self::release_peer_slot(this.pending_per_peer, source);
                }
            }

            Some(result)
        } else {
            None
        };

        Poll::Ready(item)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.in_flight, Some(self.in_flight))
    }
}

impl<ZN, ZV, ZS> Downloads<ZN, ZV, ZS>
where
    ZN: Service<zn::Request, Response = zn::Response, Error = BoxError> + Send + Clone + 'static,
    ZN::Future: Send,
    ZV: Service<tx::Request, Response = tx::Response, Error = BoxError> + Send + Clone + 'static,
    ZV::Future: Send,
    ZS: Service<zs::ReadRequest, Response = zs::ReadResponse, Error = BoxError>
        + Send
        + Clone
        + 'static,
    ZS::Future: Send,
{
    /// Initialize a new download stream with the provided services.
    ///
    /// `network` is used to download transactions.
    /// `verifier` is used to verify transactions.
    /// `state` is used to check if transactions are already in the state.
    /// `expose_peer_addresses` controls whether legacy peer labels are unredacted.
    /// `max_transaction_bytes` limits the serialized size of accepted transactions.
    /// `peer_cooldowns` lists the peers whose transactions are not verified.
    /// `verification_finished` is signalled after each task sends its result.
    ///
    /// The [`Downloads`] stream is agnostic to the network policy, so retry and
    /// timeout limits should be applied to the `network` service passed into
    /// this constructor.
    pub fn new(
        network: ZN,
        verifier: ZV,
        state: ZS,
        expose_peer_addresses: bool,
        max_transaction_bytes: u64,
        peer_cooldowns: PeerCooldowns,
        verification_finished: Arc<Notify>,
    ) -> Self {
        let (results_tx, results) = mpsc::unbounded_channel();
        #[cfg(feature = "ycash")]
        let (state_failures_tx, state_failures) = mpsc::unbounded_channel();
        Self {
            network,
            verifier,
            state,
            expose_peer_addresses,
            max_transaction_bytes,
            peer_cooldowns,
            verification_finished,
            pending: FuturesUnordered::new(),
            results_tx,
            results,
            in_flight: 0,
            cancel_handles: HashMap::new(),
            pending_per_peer: HashMap::new(),
            #[cfg(feature = "ycash")]
            state_failures_tx,
            #[cfg(feature = "ycash")]
            state_failures,
            #[cfg(feature = "ycash")]
            deferred: Default::default(),
            #[cfg(feature = "yugen")]
            yugen_backoff: Default::default(),
            #[cfg(feature = "yugen")]
            yugen_leaf_bytes: Default::default(),
        }
    }

    /// kogany (Yugen, mempool policy): reads the pooled leaf bytes from `handle` (the storage's,
    /// [`super::storage::Storage::yugen_leaf_bytes_handle`]) for the early leaf cap check.
    #[cfg(feature = "yugen")]
    pub fn with_yugen_leaf_bytes(mut self, handle: Arc<std::sync::atomic::AtomicU64>) -> Self {
        self.yugen_leaf_bytes = handle;
        self
    }

    /// Queue a transaction for download (if needed) and verification.
    ///
    /// Returns the action taken in response to the queue request.
    ///
    /// When `source` is `Some`, the per-peer cap
    /// [`MAX_INBOUND_CONCURRENCY_PER_PEER`] is enforced; crawler-driven and
    /// locally-pushed transactions pass `None` and are not capped per peer.
    pub fn download_if_needed_and_verify(
        &mut self,
        gossiped_tx: Gossip,
        source: Option<QueueSource>,
        rsp_tx: Option<oneshot::Sender<Result<(), BoxError>>>,
    ) -> Result<(), MempoolError> {
        self.queue(gossiped_tx, source, rsp_tx, false)
    }

    /// Queue a transaction that was pending before a chain tip reset for
    /// download (if needed) and verification.
    ///
    /// A failure can still ban `source`, but it does not start a cooldown,
    /// because the peer relayed the transaction before the reset.
    pub fn retry_after_tip_reset(
        &mut self,
        gossiped_tx: Gossip,
        source: Option<QueueSource>,
    ) -> Result<(), MempoolError> {
        self.queue(gossiped_tx, source, None, true)
    }

    #[instrument(
        skip(self, gossiped_tx, source, rsp_tx),
        fields(txid = %gossiped_tx.id(), source = tracing::field::Empty)
    )]
    #[allow(clippy::unwrap_in_result)]
    fn queue(
        &mut self,
        gossiped_tx: Gossip,
        source: Option<QueueSource>,
        mut rsp_tx: Option<oneshot::Sender<Result<(), BoxError>>>,
        retried_after_tip_reset: bool,
    ) -> Result<(), MempoolError> {
        let txid = gossiped_tx.id();
        let source_label = source
            .as_ref()
            .map(|source| queue_source_log_label(source, self.expose_peer_addresses))
            .unwrap_or_else(|| "none".to_string());
        tracing::Span::current().record("source", source_label.as_str());

        if self.cancel_handles.contains_key(&txid) {
            debug!(
                ?txid,
                queue_len = self.in_flight,
                ?MAX_INBOUND_CONCURRENCY,
                "transaction id already queued for inbound download: ignored transaction"
            );
            metrics::gauge!("mempool.currently.queued.transactions",).set(self.in_flight as f64);

            return Err(MempoolError::AlreadyQueued);
        }

        if self.in_flight >= MAX_INBOUND_CONCURRENCY {
            debug!(
                ?txid,
                queue_len = self.in_flight,
                ?MAX_INBOUND_CONCURRENCY,
                "too many transactions queued for inbound download: ignored transaction"
            );
            metrics::gauge!("mempool.currently.queued.transactions",).set(self.in_flight as f64);

            return Err(MempoolError::FullQueue);
        }

        // Per-peer cap: a single advertising peer cannot saturate the queue
        // with attacker-supplied fake txids. See `GHSA-4fc2-h7jh-287c`.
        if let Some(source) = &source {
            let count = self.pending_per_peer.get(source).copied().unwrap_or(0);
            if count >= MAX_INBOUND_CONCURRENCY_PER_PEER {
                debug!(
                    ?txid,
                    peer_queue_len = count,
                    ?MAX_INBOUND_CONCURRENCY_PER_PEER,
                    "too many transactions queued for this peer: ignored transaction"
                );
                metrics::counter!("mempool.full_queue.per_peer.total").increment(1);
                #[cfg(feature = "ycash")]
                if let Gossip::Id(txid) = &gossiped_tx {
                    self.defer(*txid, source.clone());
                }
                return Err(MempoolError::FullQueue);
            }
        }

        // This oneshot is used to signal cancellation to the download task.
        let (cancel_tx, mut cancel_rx) = oneshot::channel::<CancelDownloadAndVerify>();

        let network = self.network.clone();
        let verifier = self.verifier.clone();
        let mut state = self.state.clone();
        let download_source = source.as_ref().and_then(peer_source_from_queue_source);
        #[cfg(feature = "ycash")]
        let inv_announced = source.is_some();
        let pushed_advertiser_addr = source.as_ref().and_then(advertiser_addr_from_queue_source);
        let max_transaction_bytes = self.max_transaction_bytes;
        let peer_cooldowns = self.peer_cooldowns.clone();
        #[cfg(feature = "yugen")]
        let (yugen_state, yugen_backoff) = (self.state.clone(), self.yugen_backoff.clone());
        #[cfg(feature = "yugen")]
        let yugen_leaf_bytes = self.yugen_leaf_bytes.clone();

        let gossiped_tx_req = gossiped_tx.clone();
        #[cfg(feature = "ycash")]
        let (state_failures_tx, retry_source) = (self.state_failures_tx.clone(), source.clone());

        let fut = async move {
            if let Gossip::Tx(tx) = &gossiped_tx {
                Self::check_transaction_size(tx, max_transaction_bytes)?;
            }

            // Don't download/verify if the transaction is already in the best chain.
            Self::transaction_in_best_chain(&mut state, txid).await?;

            trace!(?txid, "transaction is not in best chain");

            let (tip_height, next_height) = match state.oneshot(zs::ReadRequest::Tip).await {
                Ok(zs::ReadResponse::Tip(None)) => Ok((None, Height(0))),
                Ok(zs::ReadResponse::Tip(Some((height, _hash)))) => {
                    let next_height =
                        (height + 1).expect("valid heights are far below the maximum");
                    Ok((Some(height), next_height))
                }
                Ok(_) => unreachable!("wrong response"),
                Err(e) => Err(TransactionDownloadVerifyError::StateError(e.into())),
            }?;

            trace!(?txid, ?next_height, "got next height");

            let (tx, advertiser_addr) = match gossiped_tx {
                Gossip::Id(txid) => {
                    let request_ids = std::iter::once(txid).collect();
                    let req = match download_source {
                        Some(source) => zn::Request::TransactionsByIdFrom {
                            ids: request_ids,
                            source,
                        },
                        None => zn::Request::TransactionsById(request_ids),
                    };

                    #[cfg(feature = "ycash")]
                    let retry_req = inv_announced.then(|| req.clone());
                    let response = network.clone().oneshot(req).await;
                    // Ycash: a `notfound` for an announced id is retried once after a short
                    // delay, as ycashd re-requests from its advertiser. The peer set names the
                    // advertiser first, and leaves it out of the retry once it answered
                    // `notfound`. Otherwise the id waits for the crawler.
                    #[cfg(feature = "ycash")]
                    let response = match (response, retry_req) {
                        (Err(e), Some(retry_req)) if is_not_found_response(&e) => {
                            tokio::time::sleep(NOTFOUND_RETRY_DELAY).await;
                            network.oneshot(retry_req).await
                        }
                        (response, _) => response,
                    };
                    let tx = match response
                        .map_err(CloneError::from)
                        .map_err(TransactionDownloadVerifyError::DownloadFailed)?
                    {
                        zn::Response::Transactions(mut txs) => txs.pop().ok_or_else(|| {
                            TransactionDownloadVerifyError::DownloadFailed(
                                BoxError::from("no transactions returned").into(),
                            )
                        })?,
                        _ => unreachable!("wrong response to transaction request"),
                    };

                    let (tx, advertiser_addr) = match tx {
                        zn::InventoryResponse::Available(tx) => tx,
                        zn::InventoryResponse::Missing(_) => {
                            return Err(TransactionDownloadVerifyError::DownloadFailed(
                                BoxError::from("transaction was missing from peer response").into(),
                            ));
                        }
                    };

                    // The Zakura codec does not check that a response only holds
                    // requested transactions. `poll_next` releases this task's
                    // cancel handle and peer slot under the verified transaction's
                    // ID, so a substituted transaction would leak them.
                    if tx.id() != txid {
                        return Err(TransactionDownloadVerifyError::DownloadFailed(
                            BoxError::from("peer responded with an unrequested transaction").into(),
                        ));
                    }

                    metrics::counter!(
                        "mempool.downloaded.transactions.total",
                        "version" => format!("{}",tx.transaction().version()),
                    ).increment(1);
                    Self::check_transaction_size(&tx, max_transaction_bytes)?;
                    (tx, advertiser_addr)
                }
                Gossip::Tx(tx) => {
                    metrics::counter!(
                        "mempool.pushed.transactions.total",
                        "version" => format!("{}",tx.transaction().version()),
                    ).increment(1);
                    (tx, pushed_advertiser_addr)
                }
            };

            trace!(?txid, "got tx");

            // A peer can enter a cooldown after this download was queued, and
            // the crawler queues downloads without checking the cooldowns.
            let is_cooling_down = advertiser_addr
                .is_some_and(|addr| peer_cooldowns.is_cooling_down(addr.ip(), Instant::now()));
            if is_cooling_down {
                return Err(TransactionDownloadVerifyError::PeerCoolingDown);
            }

            let transaction_version = tx.transaction().version();
            let transaction_network_upgrade = tx.transaction().network_upgrade();
            // kogany (Yugen M5, Y9): a peer whose Yugen transaction was refused gets no other one
            // judged for its back-off (ycash6 `src/main.cpp:9022-9032`): deferred, not refused.
            #[cfg(feature = "yugen")]
            let yugen_peer = advertiser_addr
                .map(|addr| addr.ip())
                .filter(|_| tx.transaction().is_yugen());
            #[cfg(feature = "yugen")]
            let yugen_deferred = yugen_peer.is_some_and(|ip| {
                yugen_backoff
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .deferred(&ip, chrono::Utc::now().timestamp_micros())
            });
            #[cfg(not(feature = "yugen"))]
            let yugen_deferred = false;
            // kogany (Yugen, mempool policy): a leaf over the leaf byte cap is refused before its
            // proofs are verified (ycashd `CheckLeafPoolCap` in AcceptToMemoryPool): capacity,
            // never cached (corruption possible) and no back-off, so it is taken when sent again.
            #[cfg(feature = "yugen")]
            let yugen_leaf_full = {
                let t = tx.transaction();
                t.is_yugen()
                    && !t.is_yugen_bundle()
                    && kogany_yugen::relay::leaf_pool_full(
                        yugen_leaf_bytes.load(std::sync::atomic::Ordering::Relaxed),
                        tx.size() as u64,
                        zakura_consensus::yugen_leaf_pool_bytes(),
                    )
            };
            #[cfg(not(feature = "yugen"))]
            let yugen_leaf_full = false;
            let verified = if yugen_leaf_full {
                Err(BoxError::from(zakura_consensus::error::TransactionError::YugenRejected {
                    reason: kogany_yugen_leaf_pool_full(),
                    score: 0,
                    corruption_possible: true,
                }))
            } else if yugen_deferred {
                Err(BoxError::from(zakura_consensus::error::TransactionError::YugenRejected {
                    reason: kogany_yugen_deferred(),
                    score: 0,
                    corruption_possible: true,
                }))
            } else {
                verifier
                    .oneshot(tx::Request::Mempool {
                        transaction: tx.clone(),
                        height: next_height,
                    })
                    .await
            };
            // kogany (Yugen M5, Y9): ycashd's Yugen mempool check after the cheap rules, inputs
            // and scripts (`yugen::CheckMempoolTx`), with the relaying peer's budget; a judged
            // refusal starts the peer's back-off.
            #[cfg(feature = "yugen")]
            let verified = match verified {
                Ok(rsp) => match zakura_consensus::transaction::yugen_mempool::check(
                    yugen_state,
                    &tx,
                    yugen_peer,
                    zakura_consensus::yugen_peer_verify_rate(),
                )
                .await
                {
                    Ok(()) => Ok(rsp),
                    Err(refusal) => {
                        if let (true, Some(ip)) = (refusal.judged, yugen_peer) {
                            yugen_backoff
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .refused(ip, chrono::Utc::now().timestamp_micros());
                        }
                        Err(BoxError::from(refusal.error))
                    }
                },
                Err(error) => Err(error),
            };
            let result = verified.map(|rsp| {
                let tx::Response::Mempool { transaction, spent_mempool_outpoints } = rsp else {
                    panic!("unexpected non-mempool response to mempool request")
                };

                (transaction, spent_mempool_outpoints, tip_height)
            });

            // Hide the transaction data to avoid filling the logs
            trace!(?txid, result = ?result.as_ref().map(|_tx| ()), "verified transaction for the mempool");

            let result = result.map_err(|e| match zakura_consensus::error::TransactionError::from(e) {
                // The state could not answer a lookup. The rejected cache must not
                // remember this transaction, so a later relay retries it.
                zakura_consensus::error::TransactionError::StateUnavailable(error) => {
                    TransactionDownloadVerifyError::StateError(CloneError::from(BoxError::from(
                        error,
                    )))
                }
                error => TransactionDownloadVerifyError::Invalid {
                    error,
                    advertiser_addr,
                    tip_height,
                    transaction_version,
                    transaction_network_upgrade,
                    retried_after_tip_reset,
                },
            });

            // kogany (W9-a/F-6): keep the bytes of a failure on the tip's state for another try.
            #[cfg(feature = "ycash")]
            if let Err(TransactionDownloadVerifyError::Invalid { error, .. }) = &result {
                if super::state_retry::is_tip_state_dependent(error) {
                    let _ = state_failures_tx.send((tx, retry_source));
                }
            }

            result
        }
        .map_ok(|(tx, spent_mempool_outpoints, tip_height)| {
            metrics::counter!(
                "mempool.verified.transactions.total",
                "version" => format!("{}", tx.transaction.transaction().version()),
            ).increment(1);
            (tx, spent_mempool_outpoints, tip_height)
        })
        // Tack the hash onto the error so we can remove the cancel handle
        // on failure as well as on success.
        .map_err(move |e| Box::new((e, txid)))
        .inspect(move |result| {
            // Hide the transaction data to avoid filling the logs
            let result = result.as_ref().map(|_tx| txid);
            debug!("mempool transaction result: {result:?}");
        })
        .in_current_span();

        let results_tx = self.results_tx.clone();
        let verification_finished = self.verification_finished.clone();
        let task = tokio::spawn(async move {
            let fut = tokio::time::timeout(RATE_LIMIT_DELAY, fut);

            // Prefer the cancel handle if both are ready.
            let result = tokio::select! {
                biased;
                _ = &mut cancel_rx => {
                    trace!("task cancelled prior to completion");
                    metrics::counter!("mempool.cancelled.verify.tasks.total").increment(1);
                    if let Some(rsp_tx) = rsp_tx.take() {
                        let _ = rsp_tx.send(Err("verification cancelled".into()));
                    }

                    Ok(Err(Box::new((TransactionDownloadVerifyError::Cancelled, txid))))
                }
                verification = fut => {
                    verification
                        .inspect_err(|_elapsed| {
                            if let Some(rsp_tx) = rsp_tx.take() {
                                let _ = rsp_tx.send(Err("timeout waiting for verification result".into()));
                            }
                        })
                        .map_err(|elapsed| (txid, elapsed))
                        .map(|inner_result| {
                            match inner_result {
                                Ok((transaction, spent_mempool_outpoints, tip_height)) => Ok((transaction, spent_mempool_outpoints, tip_height, rsp_tx)),
                                Err(boxed_err) => {
                                    let (tx_verifier_error, tx_id) = *boxed_err;
                                    if let Some(rsp_tx) = rsp_tx.take() {
                                        let error_msg = format!(
                                            "failed to validate tx: {tx_id}, error: {tx_verifier_error}"
                                        );
                                        // Ycash (kogany W7-e): the same text, with ycashd's
                                        // reject code and reason taken from the typed error.
                                        #[cfg(feature = "ycash")]
                                        let error_msg = zakura_rpc::methods::ycash_reject::MempoolRejection::new(
                                            error_msg,
                                            match &tx_verifier_error {
                                                TransactionDownloadVerifyError::Invalid { error, .. } => Some(error),
                                                _ => None,
                                            },
                                        );
                                        let _ = rsp_tx.send(Err(error_msg.into()));
                                    };

                                    Err(Box::new((tx_verifier_error, tx_id)))
                                }
                            }
                        })
                },
            };

            // Send before signalling, so a mempool woken by the signal can drain
            // this result. The receiver is gone if the downloader was reset or dropped.
            let _ = results_tx.send(result);
            verification_finished.notify_one();
        });

        self.pending.push(task);
        self.in_flight += 1;
        if let Some(source) = &source {
            // The per-peer cap check above ensures this can't exceed
            // `MAX_INBOUND_CONCURRENCY_PER_PEER`.
            *self.pending_per_peer.entry(source.clone()).or_insert(0) += 1;
        }
        assert!(
            self.cancel_handles
                .insert(txid, (cancel_tx, gossiped_tx_req, source))
                .is_none(),
            "transactions are only queued once"
        );

        debug!(
            ?txid,
            queue_len = self.in_flight,
            ?MAX_INBOUND_CONCURRENCY,
            "queued transaction hash for download"
        );
        metrics::gauge!("mempool.currently.queued.transactions",).set(self.in_flight as f64);
        metrics::counter!("mempool.queued.transactions.total").increment(1);

        Ok(())
    }

    /// Cancel download/verification tasks of transactions with the
    /// given transaction hash (see [`UnminedTxId::mined_id`]).
    pub fn cancel(&mut self, mined_ids: &HashSet<transaction::Hash>) {
        // TODO: this can be simplified with [`HashMap::drain_filter`] which
        // is currently nightly-only experimental API.
        let removed_txids: Vec<UnminedTxId> = self
            .cancel_handles
            .keys()
            .filter(|txid| mined_ids.contains(&txid.mined_id()))
            .cloned()
            .collect();

        for txid in removed_txids {
            if let Some((cancel_tx, _gossip, source)) = self.cancel_handles.remove(&txid) {
                let _ = cancel_tx.send(CancelDownloadAndVerify);
                if let Some(source) = source {
                    Self::release_peer_slot(&mut self.pending_per_peer, source);
                }
            }
        }
    }

    /// Cancel all running tasks and reset the downloader state.
    // Note: copied from zakurad/src/components/sync/downloads.rs
    pub fn cancel_all(&mut self) {
        // Replace the pending task list and the result channel, dropping
        // queued results.
        let _ = std::mem::take(&mut self.pending);
        (self.results_tx, self.results) = mpsc::unbounded_channel();
        #[cfg(feature = "ycash")]
        {
            (self.state_failures_tx, self.state_failures) = mpsc::unbounded_channel();
        }
        self.in_flight = 0;
        // Signal cancellation to all running tasks.
        // Since we already replaced the result channel above, their results
        // are dropped silently.
        for (_hash, (cancel_tx, _gossip, _source)) in self.cancel_handles.drain() {
            let _ = cancel_tx.send(CancelDownloadAndVerify);
        }
        self.pending_per_peer.clear();
        #[cfg(feature = "ycash")]
        self.deferred.clear();
        assert!(self.pending.is_empty());
        assert!(self.cancel_handles.is_empty());
        metrics::gauge!("mempool.currently.queued.transactions",).set(self.in_flight as f64);
    }

    /// kogany (F-S5-16): keeps an inv-announced id the per-peer cap refused, within the bounds.
    #[cfg(feature = "ycash")]
    fn defer(&mut self, txid: UnminedTxId, source: QueueSource) {
        if self.deferred.len() >= MAX_DEFERRED
            || self.deferred.iter().any(|(id, _)| *id == txid)
            || self
                .deferred
                .iter()
                .filter(|(_, peer)| *peer == source)
                .count()
                >= MAX_DEFERRED_PER_PEER
        {
            return;
        }
        self.deferred.push_back((txid, source));
    }

    /// kogany (F-S5-16): the deferred ids whose peer has a free download slot now, oldest first,
    /// at most as many per peer as it has free slots. The caller queues each again with
    /// [`Self::download_if_needed_and_verify`] unless the mempool already has or refused it.
    #[cfg(feature = "ycash")]
    pub fn take_deferred_ready(&mut self) -> Vec<(Gossip, QueueSource)> {
        let mut free: HashMap<QueueSource, usize> = HashMap::new();
        let mut ready = Vec::new();
        let pending_per_peer = &self.pending_per_peer;
        let cancel_handles = &self.cancel_handles;
        self.deferred.retain(|(txid, source)| {
            if cancel_handles.contains_key(txid) {
                return false;
            }
            let slots = free.entry(source.clone()).or_insert_with(|| {
                MAX_INBOUND_CONCURRENCY_PER_PEER
                    .saturating_sub(pending_per_peer.get(source).copied().unwrap_or(0))
            });
            if *slots == 0 {
                return true;
            }
            *slots -= 1;
            ready.push((Gossip::Id(*txid), source.clone()));
            false
        });
        ready
    }

    /// Decrement the per-peer pending count for `source`, removing the entry
    /// when it reaches zero.
    fn release_peer_slot(pending_per_peer: &mut HashMap<QueueSource, usize>, source: QueueSource) {
        if let Some(count) = pending_per_peer.get_mut(&source) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                pending_per_peer.remove(&source);
            }
        }
    }

    /// kogany (W9-a/F-6): the transactions whose verification failed on the tip's state since the
    /// last call (each is sent before its task's result).
    #[cfg(feature = "ycash")]
    pub fn take_state_failures(&mut self) -> Vec<super::state_retry::Retry> {
        let mut failures = Vec::new();
        while let Ok(failure) = self.state_failures.try_recv() {
            failures.push(failure);
        }
        failures
    }

    /// Get the number of currently in-flight download tasks.
    pub fn in_flight(&self) -> usize {
        self.in_flight
    }

    /// Get a list of the currently pending transaction requests.
    pub fn transaction_requests(&self) -> impl Iterator<Item = (&Gossip, &Option<QueueSource>)> {
        self.cancel_handles
            .iter()
            .map(|(_tx_id, (_handle, tx, source))| (tx, source))
    }

    /// Reject transactions that exceed the configured serialized size limit.
    fn check_transaction_size(
        transaction: &transaction::UnminedTx,
        max_transaction_bytes: u64,
    ) -> Result<(), TransactionDownloadVerifyError> {
        if usize::try_from(max_transaction_bytes)
            .is_ok_and(|max_transaction_bytes| transaction.size() > max_transaction_bytes)
        {
            return Err(TransactionDownloadVerifyError::PolicyRejected(
                NonStandardTransactionError::TransactionTooLarge {
                    actual_bytes: transaction.size(),
                    max_bytes: max_transaction_bytes,
                },
            ));
        }

        Ok(())
    }

    /// Check if transaction is already in the best chain.
    async fn transaction_in_best_chain(
        state: &mut ZS,
        txid: UnminedTxId,
    ) -> Result<(), TransactionDownloadVerifyError> {
        match state
            .ready()
            .await
            .map_err(CloneError::from)
            .map_err(TransactionDownloadVerifyError::StateError)?
            .call(zs::ReadRequest::Transaction(txid.mined_id()))
            .await
        {
            Ok(zs::ReadResponse::Transaction(None)) => Ok(()),
            Ok(zs::ReadResponse::Transaction(Some(_))) => {
                Err(TransactionDownloadVerifyError::InState)
            }
            Ok(_) => unreachable!("wrong response"),
            Err(e) => Err(TransactionDownloadVerifyError::StateError(e.into())),
        }?;

        Ok(())
    }
}

#[pinned_drop]
impl<ZN, ZV, ZS> PinnedDrop for Downloads<ZN, ZV, ZS>
where
    ZN: Service<zn::Request, Response = zn::Response, Error = BoxError> + Send + Clone + 'static,
    ZN::Future: Send,
    ZV: Service<tx::Request, Response = tx::Response, Error = BoxError> + Send + Clone + 'static,
    ZV::Future: Send,
    ZS: Service<zs::ReadRequest, Response = zs::ReadResponse, Error = BoxError>
        + Send
        + Clone
        + 'static,
    ZS::Future: Send,
{
    fn drop(mut self: Pin<&mut Self>) {
        self.cancel_all();

        metrics::gauge!("mempool.currently.queued.transactions").set(0 as f64);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::StreamExt as _;
    use std::{
        future,
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        },
    };
    use tower::{service_fn, util::BoxCloneService};

    type PendingNetwork = BoxCloneService<zn::Request, zn::Response, BoxError>;
    type PendingVerifier = BoxCloneService<tx::Request, tx::Response, BoxError>;
    type PendingState = BoxCloneService<zs::ReadRequest, zs::ReadResponse, BoxError>;

    #[test]
    fn download_verify_error_metric_labels_ignore_details() {
        use zakura_consensus::error::TransactionError;

        use TransactionDownloadVerifyError::*;

        for detail in ["first error detail", "second error detail"] {
            assert_eq!(
                StateError(BoxError::from(detail).into()).metric_label(),
                "state_error",
            );
            assert_eq!(
                DownloadFailed(BoxError::from(detail).into()).metric_label(),
                "download_failed",
            );
        }

        for error in [
            TransactionError::WrongVersion,
            TransactionError::WrongConsensusBranchId,
        ] {
            let error = Invalid {
                error,
                advertiser_addr: None,
                tip_height: None,
                transaction_version: 5,
                transaction_network_upgrade: None,
                retried_after_tip_reset: false,
            };
            assert_eq!(error.metric_label(), "invalid");
        }
    }

    fn tx_id(index: u64) -> UnminedTxId {
        let mut bytes = [0; 32];
        bytes[..8].copy_from_slice(&index.to_le_bytes());
        UnminedTxId::from_legacy_id(transaction::Hash(bytes))
    }

    fn empty_v5_transaction(expiry_height: u32) -> transaction::UnminedTx {
        use zakura_chain::{
            block,
            parameters::NetworkUpgrade,
            transaction::{LockTime, Transaction},
        };

        transaction::UnminedTx::from(Transaction::V5 {
            network_upgrade: NetworkUpgrade::Nu5,
            lock_time: LockTime::min_lock_time_timestamp(),
            expiry_height: block::Height(expiry_height),
            inputs: Vec::new(),
            outputs: Vec::new(),
            sapling_shielded_data: None,
            orchard_shielded_data: None,
        })
    }

    fn pending_downloads() -> Downloads<PendingNetwork, PendingVerifier, PendingState> {
        Downloads::new(
            BoxCloneService::new(service_fn(|_request| {
                future::pending::<Result<zn::Response, BoxError>>()
            })),
            BoxCloneService::new(service_fn(|_request| {
                future::pending::<Result<tx::Response, BoxError>>()
            })),
            BoxCloneService::new(service_fn(|_request| {
                future::pending::<Result<zs::ReadResponse, BoxError>>()
            })),
            false,
            u64::MAX,
            PeerCooldowns::default(),
            Arc::new(Notify::new()),
        )
    }

    #[tokio::test]
    async fn retry_requests_preserve_pushed_transaction_sources() {
        let mut downloads = pending_downloads();
        let transaction = empty_v5_transaction(1);
        let source = QueueSource::LegacySocket("203.0.113.7:8233".parse().unwrap());
        downloads
            .download_if_needed_and_verify(
                Gossip::Tx(transaction.clone()),
                Some(source.clone()),
                None,
            )
            .unwrap();
        let retries: Vec<_> = downloads
            .transaction_requests()
            .map(|(tx, source)| (tx.clone(), source.clone()))
            .collect();
        downloads.cancel_all();
        for (tx, source) in retries {
            downloads
                .download_if_needed_and_verify(tx, source, None)
                .unwrap();
        }
        assert_eq!(downloads.pending_per_peer.get(&source), Some(&1));
        assert!(downloads
            .transaction_requests()
            .any(|(tx, retry_source)| tx.id() == transaction.id()
                && retry_source.as_ref() == Some(&source)));
    }

    /// kogany F-S5-16: a burst of 7 inv-announced ids from one peer with the per-peer cap at 5:
    /// the 2 refused ids are kept and queued again once the peer's slots free, so all 7 are
    /// downloaded; the deferred ids stay bounded per peer.
    #[cfg(feature = "ycash")]
    #[tokio::test]
    async fn ycash_burst_past_the_per_peer_cap_is_downloaded_when_slots_free() {
        assert_eq!(MAX_INBOUND_CONCURRENCY_PER_PEER, 5);
        let mut downloads = pending_downloads();
        let source = QueueSource::LegacySocket(([127, 0, 0, 1], 18344).into());
        let ids: Vec<UnminedTxId> = (0..7).map(tx_id).collect();

        let refused = ids
            .iter()
            .filter(|id| {
                downloads
                    .download_if_needed_and_verify(Gossip::Id(**id), Some(source.clone()), None)
                    .is_err()
            })
            .count();
        assert_eq!(refused, 2, "the cap refuses the 6th and 7th");
        assert!(
            downloads.take_deferred_ready().is_empty(),
            "no slot is free yet"
        );

        // Two downloads finish (here: cancelled as mined), freeing two slots.
        let finished: HashSet<transaction::Hash> =
            ids[..2].iter().map(|id| id.mined_id()).collect();
        downloads.cancel(&finished);
        let ready = downloads.take_deferred_ready();
        assert_eq!(
            ready
                .iter()
                .map(|(gossip, _)| gossip.id())
                .collect::<Vec<_>>(),
            ids[5..].to_vec()
        );
        for (gossip, peer) in ready {
            downloads
                .download_if_needed_and_verify(gossip, Some(peer), None)
                .expect("a freed slot takes the deferred id");
        }
        for id in &ids[2..] {
            assert!(
                downloads.cancel_handles.contains_key(id),
                "{id:?} is downloading"
            );
        }
        assert!(downloads.take_deferred_ready().is_empty());

        // The deferred ids are bounded per peer.
        for index in 100..(100 + u64::try_from(MAX_DEFERRED_PER_PEER).unwrap() + 10) {
            let _ = downloads.download_if_needed_and_verify(
                Gossip::Id(tx_id(index)),
                Some(source.clone()),
                None,
            );
        }
        assert_eq!(downloads.deferred.len(), MAX_DEFERRED_PER_PEER);
        downloads.cancel_all();
        assert!(downloads.deferred.is_empty());
    }

    #[tokio::test]
    async fn zakura_queue_source_is_counted_by_per_peer_cap() {
        let mut downloads = pending_downloads();
        let zakura_source = QueueSource::Zakura(vec![7; 32]);

        for index in 0..MAX_INBOUND_CONCURRENCY_PER_PEER {
            downloads
                .download_if_needed_and_verify(
                    Gossip::Id(tx_id(u64::try_from(index).expect("test index fits u64"))),
                    Some(zakura_source.clone()),
                    None,
                )
                .expect("within per-peer cap");
        }

        assert!(matches!(
            downloads.download_if_needed_and_verify(
                Gossip::Id(tx_id(100)),
                Some(zakura_source.clone()),
                None,
            ),
            Err(MempoolError::FullQueue)
        ));

        downloads
            .download_if_needed_and_verify(
                Gossip::Id(tx_id(101)),
                Some(QueueSource::Zakura(vec![8; 32])),
                None,
            )
            .expect("different Zakura peer has a separate cap");
        downloads
            .download_if_needed_and_verify(
                Gossip::Id(tx_id(102)),
                Some(QueueSource::LegacySocket(([127, 0, 0, 1], 8233).into())),
                None,
            )
            .expect("legacy socket has a separate cap");
        downloads.cancel_all();
    }

    #[tokio::test]
    async fn zakura_queue_source_is_sent_to_network_download_request() {
        let txid = tx_id(7);
        let peer_id = vec![7; 32];
        let (network_tx, mut network_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut downloads = Downloads::new(
            BoxCloneService::new(service_fn(move |request| {
                let network_tx = network_tx.clone();
                async move {
                    network_tx.send(request)?;
                    future::pending::<Result<zn::Response, BoxError>>().await
                }
            })),
            BoxCloneService::new(service_fn(|_request| {
                future::pending::<Result<tx::Response, BoxError>>()
            })),
            BoxCloneService::new(service_fn(|request| async move {
                match request {
                    zs::ReadRequest::Transaction(_) => Ok(zs::ReadResponse::Transaction(None)),
                    zs::ReadRequest::Tip => Ok(zs::ReadResponse::Tip(None)),
                    request => Err(format!("unexpected state request: {request:?}").into()),
                }
            })),
            false,
            u64::MAX,
            PeerCooldowns::default(),
            Arc::new(Notify::new()),
        );

        downloads
            .download_if_needed_and_verify(
                Gossip::Id(txid),
                Some(QueueSource::Zakura(peer_id.clone())),
                None,
            )
            .expect("download is queued");
        let poll_task = tokio::spawn(async move {
            let _ = downloads.next().await;
        });
        let request = tokio::time::timeout(Duration::from_secs(1), network_rx.recv())
            .await
            .expect("network request is sent")
            .expect("network request channel is open");
        assert_eq!(
            request,
            zn::Request::TransactionsByIdFrom {
                ids: HashSet::from([txid]),
                source: zn::PeerSource::Zakura(
                    zn::zakura::ZakuraPeerId::new(peer_id).expect("test peer id is within bounds")
                ),
            }
        );
        poll_task.abort();
    }

    /// Ycash: a `notfound` for an id announced by a legacy peer is re-requested once after
    /// [`NOTFOUND_RETRY_DELAY`], instead of failing the download until the crawler.
    #[cfg(feature = "ycash")]
    #[tokio::test]
    async fn notfound_from_advertiser_is_retried_once_from_it() {
        tokio::time::pause();
        let txid = tx_id(7);
        let advertiser: std::net::SocketAddr = ([127, 0, 0, 1], 8233).into();
        let (network_tx, mut network_rx) = tokio::sync::mpsc::unbounded_channel();
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut downloads = Downloads::new(
            BoxCloneService::new(service_fn(move |request: zn::Request| {
                let (network_tx, calls) = (network_tx.clone(), calls.clone());
                async move {
                    network_tx.send((request, tokio::time::Instant::now()))?;
                    if calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                        let error = zn::PeerError::NotFoundResponse(vec![txid.into()]);
                        return Err(zn::SharedPeerError::from(error).into());
                    }
                    future::pending::<Result<zn::Response, BoxError>>().await
                }
            })),
            BoxCloneService::new(service_fn(|_request| {
                future::pending::<Result<tx::Response, BoxError>>()
            })),
            BoxCloneService::new(service_fn(|request| async move {
                match request {
                    zs::ReadRequest::Transaction(_) => Ok(zs::ReadResponse::Transaction(None)),
                    zs::ReadRequest::Tip => Ok(zs::ReadResponse::Tip(None)),
                    request => Err(format!("unexpected state request: {request:?}").into()),
                }
            })),
            false,
            u64::MAX,
            PeerCooldowns::default(),
            Arc::new(Notify::new()),
        );

        downloads
            .download_if_needed_and_verify(
                Gossip::Id(txid),
                Some(QueueSource::LegacySocket(advertiser)),
                None,
            )
            .expect("download is queued");
        let poll_task = tokio::spawn(async move {
            let _ = downloads.next().await;
        });
        let (first, first_at) = network_rx.recv().await.expect("first request");
        let (second, second_at) = network_rx.recv().await.expect("retried request");
        assert_eq!(
            first,
            zn::Request::TransactionsByIdFrom {
                ids: HashSet::from([txid]),
                source: zn::PeerSource::LegacySocket(advertiser.into()),
            }
        );
        assert_eq!(first, second, "the same request is sent again");
        assert!(second_at - first_at >= NOTFOUND_RETRY_DELAY);
        poll_task.abort();
    }

    #[tokio::test]
    async fn missing_transaction_response_is_download_failure() {
        let txid = tx_id(7);
        let mut downloads = Downloads::new(
            BoxCloneService::new(service_fn(move |request| async move {
                assert!(matches!(request, zn::Request::TransactionsById(_)));
                Ok(zn::Response::Transactions(vec![
                    zn::InventoryResponse::Missing(txid),
                ]))
            })),
            BoxCloneService::new(service_fn(|_request| async move {
                panic!("missing transaction responses must not be verified");
            })),
            BoxCloneService::new(service_fn(|request| async move {
                match request {
                    zs::ReadRequest::Transaction(_) => Ok(zs::ReadResponse::Transaction(None)),
                    zs::ReadRequest::Tip => Ok(zs::ReadResponse::Tip(None)),
                    request => Err(format!("unexpected state request: {request:?}").into()),
                }
            })),
            false,
            u64::MAX,
            PeerCooldowns::default(),
            Arc::new(Notify::new()),
        );

        downloads
            .download_if_needed_and_verify(Gossip::Id(txid), None, None)
            .expect("download is queued");

        let result = tokio::time::timeout(Duration::from_secs(1), downloads.next())
            .await
            .expect("missing transaction response should complete")
            .expect("download stream should yield an item")
            .expect("missing transaction response should not time out");

        assert!(matches!(
            result,
            Err(error)
                if error.0 == txid
                    && matches!(error.1, TransactionDownloadVerifyError::DownloadFailed(_))
        ));
    }

    /// A response that holds a different transaction is a download failure. The
    /// requested ID's cancel handle and peer slot are released.
    #[tokio::test]
    async fn unrequested_transaction_response_is_download_failure() {
        let requested = tx_id(7);
        let source = QueueSource::Zakura(vec![7; 32]);
        let mut downloads = Downloads::new(
            BoxCloneService::new(service_fn(|_request| async move {
                Ok::<_, BoxError>(zn::Response::Transactions(vec![
                    zn::InventoryResponse::Available((empty_v5_transaction(1), None)),
                ]))
            })),
            BoxCloneService::new(service_fn(|_request| async move {
                panic!("unrequested transactions must not be verified");
            })),
            BoxCloneService::new(service_fn(|request| async move {
                match request {
                    zs::ReadRequest::Transaction(_) => Ok(zs::ReadResponse::Transaction(None)),
                    zs::ReadRequest::Tip => Ok(zs::ReadResponse::Tip(None)),
                    request => Err(format!("unexpected state request: {request:?}").into()),
                }
            })),
            false,
            u64::MAX,
            PeerCooldowns::default(),
            Arc::new(Notify::new()),
        );

        downloads
            .download_if_needed_and_verify(Gossip::Id(requested), Some(source.clone()), None)
            .expect("download is queued");

        let result = tokio::time::timeout(Duration::from_secs(1), downloads.next())
            .await
            .expect("unrequested transaction response should complete")
            .expect("download stream should yield an item")
            .expect("unrequested transaction response should not time out");

        assert!(matches!(
            result,
            Err(error)
                if error.0 == requested
                    && matches!(error.1, TransactionDownloadVerifyError::DownloadFailed(_))
        ));
        assert!(downloads.cancel_handles.is_empty());
        assert!(!downloads.pending_per_peer.contains_key(&source));
    }

    #[tokio::test]
    async fn pushed_transaction_at_size_limit_is_verified() {
        let transaction = empty_v5_transaction(1);
        let max_transaction_bytes = u64::try_from(transaction.size())
            .expect("serialized transaction sizes fit in u64 on supported platforms");
        let verifier_calls = Arc::new(AtomicUsize::new(0));
        let verifier_calls_for_service = verifier_calls.clone();

        let mut downloads = Downloads::new(
            BoxCloneService::new(service_fn(|_request| async move {
                panic!("pushed transactions must not be downloaded");
            })),
            BoxCloneService::new(service_fn(move |request| {
                let verifier_calls = verifier_calls_for_service.clone();
                async move {
                    verifier_calls.fetch_add(1, Ordering::SeqCst);
                    let tx::Request::Mempool { transaction, .. } = request else {
                        panic!("unexpected transaction verifier request: {request:?}");
                    };
                    let miner_fee = transaction.conventional_fee();
                    let transaction =
                        VerifiedUnminedTx::new(transaction, miner_fee, 0, 0, Arc::new(Vec::new()))
                            .expect("test transaction pays its conventional fee");

                    Ok::<_, BoxError>(tx::Response::Mempool {
                        transaction,
                        spent_mempool_outpoints: Vec::new(),
                    })
                }
            })),
            BoxCloneService::new(service_fn(|request| async move {
                match request {
                    zs::ReadRequest::Transaction(_) => Ok(zs::ReadResponse::Transaction(None)),
                    zs::ReadRequest::Tip => Ok(zs::ReadResponse::Tip(None)),
                    request => Err(format!("unexpected state request: {request:?}").into()),
                }
            })),
            false,
            max_transaction_bytes,
            PeerCooldowns::default(),
            Arc::new(Notify::new()),
        );

        downloads
            .download_if_needed_and_verify(Gossip::Tx(transaction), None, None)
            .expect("transaction at the configured limit is queued");

        let result = tokio::time::timeout(Duration::from_secs(1), downloads.next())
            .await
            .expect("pushed transaction should complete")
            .expect("download stream should yield an item")
            .expect("pushed transaction should not time out");

        assert!(result.is_ok(), "transaction at the limit should verify");
        assert_eq!(verifier_calls.load(Ordering::SeqCst), 1);
    }

    /// The mempool only drains verified transactions when it is polled, so
    /// the signal must not fire until the result can be drained.
    #[tokio::test(flavor = "multi_thread")]
    async fn verification_finished_signal_follows_drainable_result() {
        let verification_finished = Arc::new(Notify::new());
        let mut downloads = Downloads::new(
            BoxCloneService::new(service_fn(|_request| async move {
                panic!("pushed transactions must not be downloaded");
            })),
            BoxCloneService::new(service_fn(|request| async move {
                let tx::Request::Mempool { transaction, .. } = request else {
                    panic!("unexpected transaction verifier request: {request:?}");
                };
                let miner_fee = transaction.conventional_fee();
                let transaction =
                    VerifiedUnminedTx::new(transaction, miner_fee, 0, 0, Arc::new(Vec::new()))
                        .expect("test transaction pays its conventional fee");

                Ok::<_, BoxError>(tx::Response::Mempool {
                    transaction,
                    spent_mempool_outpoints: Vec::new(),
                })
            })),
            BoxCloneService::new(service_fn(|request| async move {
                match request {
                    zs::ReadRequest::Transaction(_) => Ok(zs::ReadResponse::Transaction(None)),
                    zs::ReadRequest::Tip => Ok(zs::ReadResponse::Tip(None)),
                    request => Err(format!("unexpected state request: {request:?}").into()),
                }
            })),
            false,
            u64::MAX,
            PeerCooldowns::default(),
            verification_finished.clone(),
        );

        downloads
            .download_if_needed_and_verify(Gossip::Tx(empty_v5_transaction(1)), None, None)
            .expect("pushed transaction is queued");

        tokio::time::timeout(Duration::from_secs(1), verification_finished.notified())
            .await
            .expect("finished verification should signal the mempool");

        let result = futures::FutureExt::now_or_never(downloads.next())
            .expect("signalled result should be drainable without waiting")
            .expect("download stream should yield an item")
            .expect("pushed transaction should not time out");
        assert!(result.is_ok(), "pushed transaction should verify");
    }

    /// One coalesced signal must drain a batch larger than Tokio's cooperative budget.
    #[tokio::test(start_paused = true)]
    async fn budget_yield_with_queued_results_signals_again() {
        const BATCH: usize = 500;

        let verification_finished = Arc::new(Notify::new());
        let mut downloads = Downloads::new(
            BoxCloneService::new(service_fn(|_request| async move {
                panic!("pushed transactions must not be downloaded");
            })),
            BoxCloneService::new(service_fn(|request| async move {
                let tx::Request::Mempool { transaction, .. } = request else {
                    panic!("unexpected transaction verifier request: {request:?}");
                };
                let miner_fee = transaction.conventional_fee();
                let transaction =
                    VerifiedUnminedTx::new(transaction, miner_fee, 0, 0, Arc::new(Vec::new()))
                        .expect("test transaction pays its conventional fee");

                Ok::<_, BoxError>(tx::Response::Mempool {
                    transaction,
                    spent_mempool_outpoints: Vec::new(),
                })
            })),
            BoxCloneService::new(service_fn(|request| async move {
                match request {
                    zs::ReadRequest::Transaction(_) => Ok(zs::ReadResponse::Transaction(None)),
                    zs::ReadRequest::Tip => Ok(zs::ReadResponse::Tip(None)),
                    request => Err(format!("unexpected state request: {request:?}").into()),
                }
            })),
            false,
            u64::MAX,
            PeerCooldowns::default(),
            verification_finished.clone(),
        );

        for index in 0..BATCH {
            let index = u32::try_from(index).expect("the batch size fits in u32");
            downloads
                .download_if_needed_and_verify(Gossip::Tx(empty_v5_transaction(index)), None, None)
                .expect("pushed transaction is queued");
        }

        // Paused time only advances once every runnable task has finished.
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert!(downloads.pending.iter().all(JoinHandle::is_finished));

        tokio::time::timeout(Duration::from_secs(1), async {
            let mut drained = 0;
            while drained < BATCH {
                verification_finished.notified().await;
                // Like the mempool: drain ready results, then return readiness on `Pending`.
                futures::future::poll_fn(|cx| {
                    while let Poll::Ready(Some(_)) = Pin::new(&mut downloads).poll_next(cx) {
                        drained += 1;
                    }
                    Poll::Ready(())
                })
                .await;
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("queued results must not wait for the queue checker's fallback");
        assert_eq!(downloads.in_flight(), 0);
    }

    #[tokio::test]
    async fn pushed_transaction_over_size_limit_skips_state_and_verifier() {
        let transaction = empty_v5_transaction(1);
        let actual_bytes = transaction.size();
        let max_bytes = u64::try_from(
            actual_bytes
                .checked_sub(1)
                .expect("test transaction is not empty"),
        )
        .expect("serialized transaction sizes fit in u64 on supported platforms");
        let state_calls = Arc::new(AtomicUsize::new(0));
        let state_calls_for_service = state_calls.clone();
        let verifier_calls = Arc::new(AtomicUsize::new(0));
        let verifier_calls_for_service = verifier_calls.clone();
        let peer_addr = PeerSocketAddr::from(([203, 0, 113, 7], 8233));
        let (rsp_tx, rsp_rx) = oneshot::channel();

        let mut downloads = Downloads::new(
            BoxCloneService::new(service_fn(|_request| async move {
                panic!("pushed transactions must not be downloaded");
            })),
            BoxCloneService::new(service_fn(move |_request| {
                let verifier_calls = verifier_calls_for_service.clone();
                async move {
                    verifier_calls.fetch_add(1, Ordering::SeqCst);
                    panic!("oversized pushed transactions must not be verified");
                }
            })),
            BoxCloneService::new(service_fn(move |_request| {
                let state_calls = state_calls_for_service.clone();
                async move {
                    state_calls.fetch_add(1, Ordering::SeqCst);
                    panic!("oversized pushed transactions must not query state");
                }
            })),
            false,
            max_bytes,
            PeerCooldowns::default(),
            Arc::new(Notify::new()),
        );

        downloads
            .download_if_needed_and_verify(
                Gossip::Tx(transaction),
                Some(QueueSource::LegacySocket(
                    peer_addr.remove_socket_addr_privacy(),
                )),
                Some(rsp_tx),
            )
            .expect("oversized transaction policy check is queued");

        let result = tokio::time::timeout(Duration::from_secs(1), downloads.next())
            .await
            .expect("pushed transaction should complete")
            .expect("download stream should yield an item")
            .expect("pushed transaction should not time out");
        let error = result
            .expect_err("oversized pushed transaction should be rejected")
            .1;

        assert!(matches!(
            error,
            TransactionDownloadVerifyError::PolicyRejected(
                NonStandardTransactionError::TransactionTooLarge {
                    actual_bytes: error_actual_bytes,
                    max_bytes: error_max_bytes,
                }
            ) if error_actual_bytes == actual_bytes && error_max_bytes == max_bytes
        ));
        assert_eq!(state_calls.load(Ordering::SeqCst), 0);
        assert_eq!(verifier_calls.load(Ordering::SeqCst), 0);

        let responder_error = rsp_rx
            .await
            .expect("responder should receive the policy result")
            .expect_err("responder should receive a policy rejection")
            .to_string();
        assert!(responder_error.contains(&format!(
            "transaction is {actual_bytes} bytes, exceeding the configured mempool maximum of {max_bytes} bytes"
        )));
    }

    #[tokio::test]
    async fn downloaded_transaction_over_size_limit_skips_verifier() {
        let transaction = empty_v5_transaction(1);
        let txid = transaction.id();
        let actual_bytes = transaction.size();
        let max_bytes = u64::try_from(
            actual_bytes
                .checked_sub(1)
                .expect("test transaction is not empty"),
        )
        .expect("serialized transaction sizes fit in u64 on supported platforms");
        let verifier_calls = Arc::new(AtomicUsize::new(0));
        let verifier_calls_for_service = verifier_calls.clone();

        let mut downloads = Downloads::new(
            BoxCloneService::new(service_fn(move |request| {
                let transaction = transaction.clone();
                async move {
                    assert!(matches!(request, zn::Request::TransactionsById(_)));
                    Ok::<_, BoxError>(zn::Response::Transactions(vec![
                        zn::InventoryResponse::Available((transaction, None)),
                    ]))
                }
            })),
            BoxCloneService::new(service_fn(move |_request| {
                let verifier_calls = verifier_calls_for_service.clone();
                async move {
                    verifier_calls.fetch_add(1, Ordering::SeqCst);
                    panic!("oversized downloaded transactions must not be verified");
                }
            })),
            BoxCloneService::new(service_fn(|request| async move {
                match request {
                    zs::ReadRequest::Transaction(_) => Ok(zs::ReadResponse::Transaction(None)),
                    zs::ReadRequest::Tip => Ok(zs::ReadResponse::Tip(None)),
                    request => Err(format!("unexpected state request: {request:?}").into()),
                }
            })),
            false,
            max_bytes,
            PeerCooldowns::default(),
            Arc::new(Notify::new()),
        );

        downloads
            .download_if_needed_and_verify(Gossip::Id(txid), None, None)
            .expect("oversized advertised transaction is queued");

        let result = tokio::time::timeout(Duration::from_secs(1), downloads.next())
            .await
            .expect("downloaded transaction should complete")
            .expect("download stream should yield an item")
            .expect("downloaded transaction should not time out");
        let error = result
            .expect_err("oversized downloaded transaction should be rejected")
            .1;

        assert!(matches!(
            error,
            TransactionDownloadVerifyError::PolicyRejected(
                NonStandardTransactionError::TransactionTooLarge {
                    actual_bytes: error_actual_bytes,
                    max_bytes: error_max_bytes,
                }
            ) if error_actual_bytes == actual_bytes && error_max_bytes == max_bytes
        ));
        assert_eq!(verifier_calls.load(Ordering::SeqCst), 0);
    }

    /// A directly pushed transaction from a legacy-socket peer must keep that
    /// peer's address and the transaction version on the `Invalid` verification
    /// error, so the mempool can ban or cool down that peer. Regression test for
    /// the push-path attribution gap.
    #[tokio::test]
    async fn pushed_transaction_attributes_invalid_error_to_peer() {
        for retried in [false, true] {
            pushed_transaction_failure_attribution(retried).await;
        }
    }

    /// Checks the peer attribution of a pushed transaction's verification
    /// failure, after a chain tip reset if `retried`.
    async fn pushed_transaction_failure_attribution(retried: bool) {
        use zakura_consensus::error::TransactionError;

        let peer_addr = PeerSocketAddr::from(([203, 0, 113, 7], 8233));
        let transaction = empty_v5_transaction(1);

        let mut downloads = Downloads::new(
            // The network service must never be called for a pushed transaction.
            BoxCloneService::new(service_fn(|_request| async move {
                panic!("pushed transactions must not be downloaded");
            })),
            // Reject with a consensus error that penalizes the peer.
            BoxCloneService::new(service_fn(|_request| async move {
                Err(Box::new(TransactionError::WrongVersion) as BoxError)
            })),
            BoxCloneService::new(service_fn(|request| async move {
                match request {
                    zs::ReadRequest::Transaction(_) => Ok(zs::ReadResponse::Transaction(None)),
                    zs::ReadRequest::Tip => Ok(zs::ReadResponse::Tip(None)),
                    request => Err(format!("unexpected state request: {request:?}").into()),
                }
            })),
            false,
            u64::MAX,
            PeerCooldowns::default(),
            Arc::new(Notify::new()),
        );

        let gossip = Gossip::Tx(transaction);
        let source = Some(QueueSource::LegacySocket(
            peer_addr.remove_socket_addr_privacy(),
        ));
        if retried {
            downloads.retry_after_tip_reset(gossip, source)
        } else {
            downloads.download_if_needed_and_verify(gossip, source, None)
        }
        .expect("download is queued");

        let result = tokio::time::timeout(Duration::from_secs(1), downloads.next())
            .await
            .expect("pushed transaction should complete")
            .expect("download stream should yield an item")
            .expect("pushed transaction should not time out");

        let error = result
            .expect_err("invalid pushed transaction should fail verification")
            .1;
        assert!(
            matches!(
                error,
                TransactionDownloadVerifyError::Invalid {
                    advertiser_addr: Some(addr),
                    transaction_version: 5,
                    transaction_network_upgrade: Some(NetworkUpgrade::Nu5),
                    retried_after_tip_reset,
                    ..
                } if addr == peer_addr && retried_after_tip_reset == retried
            ),
            "expected the pushed transaction failure to carry the peer address, version, and upgrade, got {error:?}"
        );
    }

    /// A state lookup failure is not a verdict on the transaction, so the mempool
    /// must not cache the transaction as rejected.
    #[tokio::test]
    async fn state_lookup_failure_is_not_cached_as_a_rejection() {
        use zakura_consensus::error::TransactionError;

        let transaction = empty_v5_transaction(1);
        let tx_id = transaction.id();

        let mut downloads = Downloads::new(
            BoxCloneService::new(service_fn(|_request| async move {
                panic!("pushed transactions must not be downloaded");
            })),
            BoxCloneService::new(service_fn(|_request| async move {
                Err(Box::new(TransactionError::StateUnavailable(
                    "read capacity exhausted".to_string(),
                )) as BoxError)
            })),
            BoxCloneService::new(service_fn(|request| async move {
                match request {
                    zs::ReadRequest::Transaction(_) => Ok(zs::ReadResponse::Transaction(None)),
                    zs::ReadRequest::Tip => Ok(zs::ReadResponse::Tip(None)),
                    request => Err(format!("unexpected state request: {request:?}").into()),
                }
            })),
            false,
            u64::MAX,
            PeerCooldowns::default(),
            Arc::new(Notify::new()),
        );

        downloads
            .download_if_needed_and_verify(Gossip::Tx(transaction), None, None)
            .expect("download is queued");

        let error = tokio::time::timeout(Duration::from_secs(1), downloads.next())
            .await
            .expect("verification should complete")
            .expect("download stream should yield an item")
            .expect("verification should not time out")
            .expect_err("an unavailable state fails verification")
            .1;
        assert!(
            matches!(error, TransactionDownloadVerifyError::StateError(_)),
            "{error:?}"
        );

        let mut storage = super::super::storage::Storage::new(&super::super::Config::default());
        storage.reject_if_needed(tx_id, error);
        assert!(!storage.contains_rejected(&tx_id));
    }

    /// A transaction served by a peer in a cooldown must not be verified, even
    /// when the crawler queued it without a peer source, and even when the
    /// cooldown started after the download was queued.
    #[tokio::test]
    async fn transaction_served_by_cooling_down_peer_is_not_verified() {
        let peer_addr = PeerSocketAddr::from(([203, 0, 113, 7], 8233));
        let transaction = empty_v5_transaction(1);
        let txid = transaction.id();
        let peer_cooldowns = PeerCooldowns::default();

        let served_transaction = transaction.clone();
        let mut downloads = Downloads::new(
            BoxCloneService::new(service_fn(move |request| {
                let transaction = served_transaction.clone();
                async move {
                    assert!(
                        matches!(request, zn::Request::TransactionsById(_)),
                        "unexpected network request: {request:?}"
                    );
                    Ok::<_, BoxError>(zn::Response::Transactions(vec![
                        zn::InventoryResponse::Available((transaction, Some(peer_addr))),
                    ]))
                }
            })),
            BoxCloneService::new(service_fn(|_request| async move {
                panic!("transactions from a cooling down peer must not be verified");
            })),
            BoxCloneService::new(service_fn(|request| async move {
                match request {
                    zs::ReadRequest::Transaction(_) => Ok(zs::ReadResponse::Transaction(None)),
                    zs::ReadRequest::Tip => Ok(zs::ReadResponse::Tip(None)),
                    request => Err(format!("unexpected state request: {request:?}").into()),
                }
            })),
            false,
            u64::MAX,
            peer_cooldowns.clone(),
            Arc::new(Notify::new()),
        );

        downloads
            .download_if_needed_and_verify(Gossip::Id(txid), None, None)
            .expect("download is queued");

        // The current-thread runtime has not run the download task yet.
        peer_cooldowns.record_invalid_transaction(peer_addr.ip(), Instant::now());

        let result = tokio::time::timeout(Duration::from_secs(1), downloads.next())
            .await
            .expect("download should complete")
            .expect("download stream should yield an item")
            .expect("download should not time out");

        let error = result
            .expect_err("a transaction from a cooling down peer should not be accepted")
            .1;
        assert!(
            matches!(error, TransactionDownloadVerifyError::PeerCoolingDown),
            "expected a peer cooldown error, got {error:?}"
        );
    }
}

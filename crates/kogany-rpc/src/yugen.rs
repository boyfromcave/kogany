//! The Yugen RPCs (kogany Yugen M5, package Y11; rpcversion 12, decision Y-6; 15 since the
//! post-quantum features of beta7 (no shape change); 14 since the PQREADY coinbase rule (no shape
//! change); 13 since the free-movement release: pool_cap_zat, pool_cap_next_zat, yugenrun,
//! yugenwithheld): `yugen_getinfo`, `yugen_getblockdata`, `yugen_getanchor`, `gettransferstatus`,
//! `submittransfer`, `submitbundle` and `yugen_checktransfer` (bundler-first, beta6), with ycashd's
//! shapes and errors (`ycash6 src/rpc/yugen.cpp`, `doc/yugen-node.md`).
//!
//! Copyright (c) 2026 The Ycash developers. Distributed under the MIT software license.
//!
//! ycashd reads its in-memory `PoolState` under `cs_main`; kogany reads the pool state from the
//! read state service (the best chain's tip, block records and nullifiers, fork-aware as
//! `zakura_state::service::yugen` reads them) and the block (with its proof sidecar) from the
//! state. A block's applied transfers are not stored: they are the block's Yugen transactions in
//! block order, a leaf's transfer and each applied record of a bundle (the record's applied
//! mask), which is the list ycashd keeps in its `BlockRecord`.
//!
//! The two write calls go through the node's own `sendrawtransaction` ([`set_send_raw`], given by
//! `zakurad` at start), so their refusals are that call's; `submitbundle` first stores the
//! bundle's two proofs in the mempool's proof store (ycashd `PutProofs`), where the mempool check
//! and the block template find them.

use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, OnceLock},
};

use serde_json::{json, Value};
use tower::{util::BoxCloneSyncService, ServiceExt};
use zakura_chain::{
    block::{self, Height},
    chain_tip::ChainTip,
    parameters::{Network, NetworkKind, NetworkUpgrade},
    transaction::{self, Transaction},
};
use zakura_node_services::block_memory::BlockHandle;
use zakura_rpc::server::{
    error::LegacyCode,
    jsonrpc::{ErrorObject, RpcResult},
};
use zakura_state::{BoxError, HashOrHeight, ReadRequest, ReadResponse};

use crate::json::{raw_hex, rpc_error, Yec};

/// ycashd's `YUGEN_RPC_VERSION`: it follows `yed_getinfo.rpcversion` (15: the post-quantum features
/// of beta7, 14: the PQREADY coinbase rule, both with no `yugen_*` shape change; 13: the
/// free-movement release).
pub const YUGEN_RPC_VERSION: i64 = 15;

/// The read state service the calls read.
pub type ReadStateService = BoxCloneSyncService<ReadRequest, ReadResponse, BoxError>;

/// The node's `sendrawtransaction`: the raw transaction's hex and `allowhighfees` in, its txid
/// (display hex) or the call's error out.
pub type SendRaw = Arc<
    dyn Fn(String, bool) -> Pin<Box<dyn Future<Output = RpcResult<String>> + Send>> + Send + Sync,
>;

static SEND_RAW: OnceLock<SendRaw> = OnceLock::new();

/// Gives the write calls the node's `sendrawtransaction`. The first call wins; without one they
/// answer ycashd's "not available" internal error.
pub fn set_send_raw(send: SendRaw) {
    let _ = SEND_RAW.set(send);
}

async fn send_raw(hex: String, allow_high_fees: bool) -> RpcResult<String> {
    match SEND_RAW.get() {
        Some(send) => send(hex, allow_high_fees).await,
        None => Err(rpc_error(
            LegacyCode::Misc,
            "sendrawtransaction is not available on this node",
        )),
    }
}

crate::kogany_rpc_trait! {
    /// The Yugen node RPCs.
    pub trait YugenRpc {
        /// Yugen upgrade state (`yugen_getinfo`).
        #[method(name = "yugen_getinfo", access = Unauthenticated)]
        async fn yugen_getinfo(&self) -> RpcResult<Value>;

        /// The block's applied Yugen transfers and its bundles (`yugen_getblockdata height`).
        #[method(name = "yugen_getblockdata", access = Unauthenticated)]
        async fn yugen_getblockdata(&self, height: i64) -> RpcResult<Value>;

        /// The note-tree root after block `height` (`yugen_getanchor height`).
        #[method(name = "yugen_getanchor", access = Unauthenticated)]
        async fn yugen_getanchor(&self, height: i64) -> RpcResult<Value>;

        /// The state of the transfer spending `nf` (`gettransferstatus nf`).
        #[method(name = "gettransferstatus", access = Unauthenticated)]
        async fn gettransferstatus(&self, nf: String) -> RpcResult<Value>;

        /// Submits a Yugen leaf transaction (`submittransfer {"tx", "route": "leaf"}`).
        #[method(name = "submittransfer", access = Unauthenticated)]
        async fn submittransfer(&self, request: Value) -> RpcResult<Value>;

        /// Submits a finished Yugen bundle and its two proofs
        /// (`submitbundle {"tx", "proofs": [a, b]}`).
        #[method(name = "submitbundle", access = Unauthenticated)]
        async fn submitbundle(&self, request: Value) -> RpcResult<Value>;

        /// The mempool admission checks of a Yugen transfer, without the mempool
        /// (`yugen_checktransfer {"tx", "route": "leaf"|"deposit", "checks": "all"|"cheap"|"proofs"}`,
        /// bundler-first, beta6; admit-first). Authenticated listeners only (ycash6: every RPC
        /// needs the RPC credentials). `"all"` (the default) is one check at a time (a second
        /// concurrent call answers `-25` `busy`); `"cheap"` is every check but the two wallet
        /// proofs, under `yugen.check_cheap_rate`; `"proofs"` is the same checks and then the
        /// proofs on a bounded pool of `yugen.check_workers` (`-25` `busy` when full or 0). The
        /// result echoes `checks`. Neither mode touches the mempool, a block or a verdict cache.
        #[method(name = "yugen_checktransfer", access = Admin)]
        async fn yugen_checktransfer(&self, request: Value) -> RpcResult<Value>;
    }
    dispatch = YugenRpcDispatch;
}

/// [`YugenRpc`] on a node.
#[derive(Clone)]
pub struct YugenRpcImpl<Tip> {
    network: Network,
    latest_chain_tip: Tip,
    read_state: ReadStateService,
}

impl<Tip> YugenRpcImpl<Tip>
where
    Tip: ChainTip + Clone + Send + Sync + 'static,
{
    /// The calls on `network`, over the chain tip and the read state service.
    pub fn new(network: Network, latest_chain_tip: Tip, read_state: ReadStateService) -> Self {
        Self {
            network,
            latest_chain_tip,
            read_state,
        }
    }

    /// These methods as a server extension.
    pub fn into_extension(self) -> zakura_rpc::server::kogany_extension::RpcExtension {
        YugenRpcDispatch(self).into_extension()
    }

    async fn read(&self, request: ReadRequest) -> RpcResult<ReadResponse> {
        self.read_state
            .clone()
            .oneshot(request)
            .await
            .map_err(|e| rpc_error(LegacyCode::Misc, e.to_string()))
    }

    /// ycashd `RecordAt`: the best chain's record at `height`, or its `-8`.
    async fn record_at(
        &self,
        height: i64,
    ) -> RpcResult<(Height, kogany_yugen::state::BlockRecord)> {
        let none = || {
            rpc_error(
                LegacyCode::InvalidParameter,
                "no Yugen state at that height (below activation or above the tip)",
            )
        };
        let h = u32::try_from(height).map(Height).map_err(|_| none())?;
        match self.read(ReadRequest::YugenBlockRecord(h)).await? {
            ReadResponse::YugenBlockRecord(Some(record)) => Ok((h, record)),
            _ => Err(none()),
        }
    }
}

/// ycashd's `YugenNetworkByte`.
fn network_byte(network: &Network) -> u8 {
    match network.kind() {
        NetworkKind::Mainnet => 0,
        NetworkKind::Regtest => 2,
        NetworkKind::Testnet => 1,
    }
}

/// A 32-byte hash in display order (`uint256::GetHex`).
fn display(bytes: [u8; 32]) -> String {
    let mut b = bytes;
    b.reverse();
    hex::encode(b)
}

/// The best-chain block at `height`.
async fn block_at<Tip>(rpc: &YugenRpcImpl<Tip>, height: Height) -> RpcResult<BlockHandle>
where
    Tip: ChainTip + Clone + Send + Sync + 'static,
{
    match rpc
        .read(ReadRequest::Block(HashOrHeight::Height(height)))
        .await?
    {
        ReadResponse::Block(Some(block)) => Ok(block),
        _ => Err(rpc_error(LegacyCode::Misc, "can't read block from disk")),
    }
}

/// One applied transfer of a block: its transaction's txid and its §7.1 bytes.
type AppliedTransfer = (transaction::Hash, Vec<u8>);

/// The block's applied transfers in block order and its bundle entries (B-RPC-2), as ycashd
/// lists them.
fn block_data(
    network: &Network,
    block: &block::BlockRef,
    height: Height,
    record: &kogany_yugen::state::BlockRecord,
) -> (Vec<AppliedTransfer>, Vec<Value>) {
    let mut transfers: Vec<AppliedTransfer> = Vec::new();
    let mut bundles = Vec::new();
    let activation = network.yugen_activation_height().map(|h| h.0).unwrap_or(0);
    let branch_id = NetworkUpgrade::current(network, height)
        .branch_id_on(network)
        .map(u32::from)
        .unwrap_or_default();
    for tx in block.transactions() {
        let Some(field) = tx.yugen() else { continue };
        let txid = tx.hash();
        if !field.is_bundle() {
            transfers.push((txid, field.transfer.clone()));
            continue;
        }
        // ycashd skips a bundle that does not decode (it cannot be in a valid block).
        let Ok(bundle) = kogany_yugen::bundle::decode(&field.transfer) else {
            continue;
        };
        let mask = record
            .masks
            .iter()
            .find(|(id, _)| *id == txid.0)
            .map(|(_, m)| m.clone())
            .unwrap_or_default();
        let (mut indexes, mut nf1) = (Vec::new(), Vec::new());
        let (mut fee, mut skipped) = (0u64, 0u64);
        for (k, r) in bundle.records.iter().enumerate() {
            if mask.get(k).copied().unwrap_or(false) {
                indexes.push(transfers.len());
                nf1.push(raw_hex(&r.transfer.nf[0]));
                transfers.push((txid, r.transfer.encode()));
                fee = fee.saturating_add(r.transfer.fee());
            } else {
                skipped = skipped.saturating_add(r.transfer.fee());
            }
        }
        let stmt = kogany_yugen::verify::bundle::bundle_views(
            &bundle,
            branch_id,
            network_byte(network),
            height.0,
            activation,
            0,
        )
        .ok()
        .map(|(_, stmt)| raw_hex(&stmt));
        let b = &field.transfer;
        let n = b.len();
        let hashes = |from: usize, to: usize| {
            n.checked_sub(from)
                .zip(n.checked_sub(to))
                .and_then(|(s, e)| b.get(s..e))
                .map(raw_hex)
                .unwrap_or_default()
        };
        let held = block
            .yugen_proofs()
            .entries
            .iter()
            .find(|e| e.txid == txid)
            .map(|e| e.proofs.clone())
            .or_else(|| zakura_consensus::transaction::yugen_mempool::proofs(&txid))
            .filter(|p| p.len() == 2);
        let size = |i: usize| match &held {
            Some(p) => p.get(i).map_or(Value::Null, |p| json!(p.len())),
            None => Value::Null,
        };
        bundles.push(json!({
            "txid": txid.to_string(),
            "stmt": stmt,
            "proof_hash_a": hashes(64, 32),
            "proof_hash_b": hashes(32, 0),
            "transfers": bundle.records.len(),
            "applied": indexes.len(),
            "transfer_indexes": indexes,
            "nf1": nf1,
            "proof_a_bytes": size(0),
            "proof_b_bytes": size(1),
            "fee_zat": fee,
            "skipped_fee_zat": skipped,
        }));
    }
    (transfers, bundles)
}

/// The nullifiers of a leaf transaction's transfer (ycashd `GetYugenTransfer`, a leaf only).
fn leaf_nullifiers(tx: &Transaction) -> Option<[[u8; 32]; 2]> {
    let field = tx.yugen()?;
    if field.is_bundle() {
        return None;
    }
    kogany_yugen::leaf::decode_transfer(&field.transfer)
        .ok()
        .map(|t| t.nf)
}

/// ycashd `DecodeHexTx`; `None` for anything that is not one whole transaction.
fn decode_tx(hex_text: &str) -> Option<Transaction> {
    let bytes = hex::decode(hex_text).ok()?;
    Transaction::zcash_deserialize_bounded(&mut &*bytes).ok()
}

/// ycashd `IsHex`: an even, non-zero number of hex digits.
fn is_hex(text: &str) -> bool {
    !text.is_empty() && text.len().is_multiple_of(2) && text.bytes().all(|c| c.is_ascii_hexdigit())
}

fn invalid(message: &str) -> ErrorObject {
    rpc_error(LegacyCode::InvalidParameter, message)
}

/// `yugen_checktransfer`'s refusal code for one of kogany's internal reasons: the closed set the
/// bundler matches exactly (ycash6 #173, yugen-bundler #2). Any reason not listed is `malformed`.
pub(crate) fn refusal_code(reason: &str) -> &'static str {
    match reason {
        "bad-yugen-tx-before-activation" => "not-active",
        "yugen-state-unavailable"
        | "yugen-verifier-failed"
        | "yugen-verifier-gave-up"
        | "yugen-verify-deferred"
        | "yugen-verify-root"
        | "yugen-stale-in-pool" => "node-fault",
        "bad-yugen-leaf-without-leaffee" | "not-a-deposit" | "bad-yugen-not-a-deposit" => {
            "wrong-route"
        }
        "bad-yugen-transfer-fee-class" | "bad-yugen-bundle-transfer-fee-class" => "fee-too-low",
        "bad-yugen-anchor"
        | "bad-yugen-leaf-expiry"
        | "bad-yugen-bundle-anchor"
        | "bad-yugen-bundle-anchor-root"
        | "bad-yugen-bundle-expiry"
        | "tx-expiring-soon"
        | "tx-overwinter-expired" => "anchor-window",
        "bad-yugen-nullifier-spent"
        | "bad-yugen-bundle-deposit-missing"
        | "bad-txns-inputs-missingorspent"
        | "bad-txns-inputs-spent" => "spent",
        "bad-yugen-nullifier-in-mempool"
        | "bad-yugen-bundle-deposit-in-mempool"
        | "txn-mempool-conflict" => "conflict",
        "txn-already-in-mempool" => "duplicate",
        "bad-yugen-proof" | "bad-yugen-bundle-proof" => "bad-proof",
        "bad-yugen-bundle-deposit-unconfirmed" => "deposit-unconfirmed",
        "bad-yugen-bundle-deposit-coin" => "deposit-coin",
        "bad-yugen-bundle-deposit-script" => "deposit-script",
        "bad-yugen-bundle-deposit-balance" | "bad-yugen-leaf-deposit-balance" => "deposit-balance",
        // Lead architect's ruling 2 (2026-12-02): the pool's value cap and a full note tree are
        // temporary capacity refusals (the wallet waits and retries), not malformed.
        "bad-yugen-value-cap" | "bad-yugen-tree-full" => "capacity",
        _ => "malformed",
    }
}

/// A `yugen_checktransfer` refusal: `<code>: <reason>`, `-25` busy, `-27` duplicate, else `-26`.
fn refusal(reason: &str) -> ErrorObject {
    refusal_with(reason, "")
}

/// [`refusal`] with ycash6's ` (<detail>)` suffix when `detail` is not empty.
fn refusal_with(reason: &str, detail: &str) -> ErrorObject {
    let code = refusal_code(reason);
    let reason = if detail.is_empty() {
        reason.to_owned()
    } else {
        format!("{reason} ({detail})")
    };
    let number = match code {
        "busy" => LegacyCode::Verify,
        "duplicate" => LegacyCode::VerifyAlreadyInChain,
        _ => LegacyCode::VerifyRejected,
    };
    rpc_error(number, format!("{code}: {reason}"))
}

/// ycashd's `TX_EXPIRING_SOON_THRESHOLD`.
const TX_EXPIRING_SOON_THRESHOLD: u32 = 3;

/// ycashd `IsExpiredTx`: `expiry` is set and `next > expiry`.
fn expired(expiry: Option<Height>, next: Height) -> bool {
    expiry.is_some_and(|e| e.0 != 0 && next.0 > e.0)
}

/// ycashd `IsExpiringSoonTx`: `expiry` is set and `next + threshold > expiry`.
pub(crate) fn expiring_soon(expiry: Option<Height>, next: Height) -> bool {
    expiry.is_some_and(|e| e.0 != 0 && next.0.saturating_add(TX_EXPIRING_SOON_THRESHOLD) > e.0)
}

/// The one-check-at-a-time slot of `yugen_checktransfer` (ycash6 `g_checkTransferMutex`).
static CHECK_BUSY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The held slot; released on drop.
pub(crate) struct CheckSlot(());

impl CheckSlot {
    /// The slot, or `None` while another check holds it.
    pub(crate) fn try_take() -> Option<Self> {
        use std::sync::atomic::Ordering;
        CHECK_BUSY
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| CheckSlot(()))
    }
}

impl Drop for CheckSlot {
    fn drop(&mut self) {
        CHECK_BUSY.store(false, std::sync::atomic::Ordering::Release);
    }
}

/// ycash6 `TakeCheckToken`: `per_minute` checks a minute (at least 1), a token bucket with a
/// burst of the same.
pub(crate) struct CheckBucket(std::sync::Mutex<(f64, i64)>);

impl CheckBucket {
    pub(crate) const fn new() -> Self {
        CheckBucket(std::sync::Mutex::new((-1.0, 0)))
    }

    /// Takes a token at `now` (microseconds); `false` when the bucket is empty.
    pub(crate) fn take(&self, now: i64, per_minute: i64) -> bool {
        let mut b = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let rate = per_minute.max(1) as f64;
        if b.0 < 0.0 {
            b.0 = rate;
        }
        // A clock stepping back refills nothing (and never drains the bucket).
        b.0 = rate.min(b.0 + (now - b.1).max(0) as f64 * rate / 60e6);
        b.1 = now;
        if b.0 < 1.0 {
            return false;
        }
        b.0 -= 1.0;
        true
    }
}

fn now_micros() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_micros()).unwrap_or(i64::MAX))
}

/// The `"cheap"` budget (`yugen.check_cheap_rate`).
static CHEAP_BUCKET: CheckBucket = CheckBucket::new();

/// The `"proofs"` checks verifying now (ycash6's `-yugencheckworkers` pool).
static PROOF_WORKERS_BUSY: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// A held `"proofs"` worker; released on drop.
pub(crate) struct ProofWorker(());

impl ProofWorker {
    /// A worker of `workers`, or `None` while all are in use (always, when `workers` is 0).
    pub(crate) fn try_take(workers: u32) -> Option<Self> {
        use std::sync::atomic::Ordering;
        // A plain CAS loop: `fetch_update` is deprecated on newer toolchains and `try_update`
        // does not exist on older ones (as zakura-quic's `try_add`).
        let mut held = PROOF_WORKERS_BUSY.load(Ordering::Acquire);
        loop {
            if held >= workers {
                return None;
            }
            match PROOF_WORKERS_BUSY.compare_exchange_weak(
                held,
                held + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(ProofWorker(())),
                Err(current) => held = current,
            }
        }
    }
}

impl Drop for ProofWorker {
    fn drop(&mut self) {
        PROOF_WORKERS_BUSY.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

/// What a check holds while it verifies: the `"all"` slot or a `"proofs"` worker.
pub(crate) enum Guard {
    /// The one `"all"` slot.
    Slot(CheckSlot),
    /// A `"proofs"` worker.
    Worker(ProofWorker),
}

/// `yugen_checktransfer`'s `checks`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Checks {
    All,
    Cheap,
    Proofs,
}

impl Checks {
    /// `checks` (absent: `"all"`); anything else is `-8`.
    pub(crate) fn parse(value: Option<&Value>) -> Result<Self, ErrorObject> {
        match value {
            None => Ok(Checks::All),
            Some(Value::String(s)) if s == "all" => Ok(Checks::All),
            Some(Value::String(s)) if s == "cheap" => Ok(Checks::Cheap),
            Some(Value::String(s)) if s == "proofs" => Ok(Checks::Proofs),
            _ => Err(invalid("checks: \"all\", \"cheap\" or \"proofs\"")),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Checks::All => "all",
            Checks::Cheap => "cheap",
            Checks::Proofs => "proofs",
        }
    }
}

/// The pool-rule verdict of a trial, as `yugen_mempool::check` gives it before the proofs
/// (`"cheap"` stops here).
pub(crate) fn trial_verdict(
    trial: &zakura_state::yugen::YugenMempoolTrial,
) -> Result<(), ErrorObject> {
    use zakura_state::yugen::YugenTrialOutcome;
    if trial.tip.is_none() {
        return Err(refusal("yugen-state-unavailable"));
    }
    match &trial.outcome {
        YugenTrialOutcome::NotYugen => Err(refusal("bad-yugen-tx-before-activation")),
        YugenTrialOutcome::PreCheck(reason) => Err(refusal(reason)),
        YugenTrialOutcome::Refused(reject) => Err(refusal(reject.reason)),
        YugenTrialOutcome::NodeFault(_) => Err(refusal("yugen-state-unavailable")),
        YugenTrialOutcome::Pass {
            leaf_anchor: Some(_),
            ..
        } => Ok(()),
        YugenTrialOutcome::Pass { .. } => Err(refusal("yugen-state-unavailable")),
    }
}

/// The `-25` `busy` answer.
fn busy() -> ErrorObject {
    rpc_error(LegacyCode::Verify, "busy")
}

/// The coin a deposit input spends (item 4, as ycash6): unspent in the confirmed UTXO set and
/// not coinbase. `utxo` is the best chain's (`Some((from_coinbase, output))`); `in_mempool` says a
/// mempool transaction creates it.
pub(crate) fn deposit_coin(
    utxo: Option<(bool, zakura_chain::transparent::Output)>,
    in_mempool: bool,
) -> Result<zakura_chain::transparent::Output, &'static str> {
    match utxo {
        Some((false, output)) => Ok(output),
        Some((true, _)) => Err("bad-yugen-bundle-deposit-coin"),
        None if in_mempool => Err("bad-yugen-bundle-deposit-unconfirmed"),
        None => Err("bad-yugen-bundle-deposit-missing"),
    }
}

/// The nullifiers of every Yugen transfer `tx` carries (a leaf's two, each record's of a bundle).
fn all_nullifiers(tx: &Transaction) -> Vec<[u8; 32]> {
    let Some(field) = tx.yugen() else {
        return Vec::new();
    };
    if field.is_bundle() {
        kogany_yugen::bundle::decode(&field.transfer)
            .map(|b| b.records.iter().flat_map(|r| r.transfer.nf).collect())
            .unwrap_or_default()
    } else {
        leaf_nullifiers(tx).map(Vec::from).unwrap_or_default()
    }
}

/// One deposit input as `yugen_checktransfer` checks it: its scriptSig and the coin it spends.
pub(crate) struct DepositInput {
    pub(crate) prevout: kogany_yugen::yugen_ref::bundle::Outpoint,
    pub(crate) script_sig: Vec<u8>,
    pub(crate) lock_script: Vec<u8>,
    pub(crate) value: u64,
}

/// The §15.5 rule for a deposit carried in a leaf envelope, as a bundle's B6 applies it
/// (`zakura_state::check::yugen::bundle_masked_rules_and_run`): each coin P2PKH or `TX_PQPKH`,
/// each scriptSig signing `dep_sighash` (`DepositSignatureChecker`), and SPEC-220's balance
/// `Σvin = Σvout + vb_in`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn check_deposit_inputs(
    transfer_hash: &[u8; 48],
    branch_id: u32,
    net: u8,
    network: &Network,
    height: Height,
    inputs: &[DepositInput],
    output_values: &[i64],
    value_balance: i64,
) -> Result<(), &'static str> {
    use kogany_yugen::bundle::{deposit_script_ok, deposit_sighash};
    let flags = zakura_script::deposit_script_flags(network, height);
    let prevouts: Vec<_> = inputs.iter().map(|i| i.prevout).collect();
    let mut total: i128 = 0;
    for (k, input) in inputs.iter().enumerate() {
        if !deposit_script_ok(&input.lock_script) {
            return Err("bad-yugen-bundle-deposit-coin");
        }
        let k = u32::try_from(k).map_err(|_| "bad-yugen-bundle-deposit-coin")?;
        let sighash = |code: &[u8]| {
            deposit_sighash(
                branch_id,
                net,
                transfer_hash,
                &prevouts,
                k,
                input.value,
                code,
            )
        };
        zakura_script::verify_deposit_input(&input.script_sig, &input.lock_script, flags, &sighash)
            .map_err(|_| "bad-yugen-bundle-deposit-script")?;
        total += i128::from(input.value);
    }
    let out: i128 = output_values.iter().map(|v| i128::from(*v)).sum();
    if value_balance >= 0 || total != out - i128::from(value_balance) {
        return Err("bad-yugen-bundle-deposit-balance");
    }
    Ok(())
}

#[async_trait::async_trait]
impl<Tip> YugenRpc for YugenRpcImpl<Tip>
where
    Tip: ChainTip + Clone + Send + Sync + 'static,
{
    async fn yugen_getinfo(&self) -> RpcResult<Value> {
        let tip = self
            .latest_chain_tip
            .best_tip_height()
            .map_or(-1, |h| i64::from(h.0));
        let next = Height(u32::try_from(tip.saturating_add(1)).unwrap_or(0));
        let activation = self
            .network
            .yugen_activation_height()
            .map_or(-1, |h| i64::from(h.0));
        let branch_id = NetworkUpgrade::Yugen
            .branch_id_on(&self.network)
            .map_or(0, |id| i64::from(u32::from(id)));
        let mut o = serde_json::Map::new();
        o.insert("rpcversion".into(), json!(YUGEN_RPC_VERSION));
        o.insert("active".into(), json!(self.network.is_yugen_active(next)));
        o.insert("activation_height".into(), json!(activation));
        o.insert("branch_id".into(), json!(branch_id));
        o.insert("network".into(), json!(network_byte(&self.network)));
        o.insert("tip_height".into(), json!(tip));
        o.insert("anchor_window".into(), json!(96));
        o.insert("anchor_grid".into(), json!(16));
        // §13.3.6: the pool cap, in zatoshi, always present: in force at the tip,
        // `cap(max(tip_height, 0))`, and the one the next block's deposits are held to,
        // `cap(tip_height + 1)` (the room left is `pool_cap_next_zat - pool_balance_zat`).
        let at_tip = Height(u32::try_from(tip.max(0)).unwrap_or(0));
        o.insert(
            "pool_cap_zat".into(),
            json!(self.network.yugen_pool_cap(at_tip)),
        );
        o.insert(
            "pool_cap_next_zat".into(),
            json!(self.network.yugen_pool_cap(next)),
        );
        if let ReadResponse::YugenSnapshot(Some(snapshot)) =
            self.read(ReadRequest::YugenSnapshot { hash: None }).await?
        {
            if let (Some(pool), Some(record)) = (snapshot.tip, snapshot.record) {
                // tree_size: cm* and every appended commitment.
                let size = record
                    .tree_size_before
                    .saturating_add(record.cms_added)
                    .max(1);
                o.insert("tree_size".into(), json!(size));
                o.insert("root".into(), json!(raw_hex(&record.root_after)));
                o.insert(
                    "pool_balance".into(),
                    serde_json::to_value(Yec(pool.balance)).unwrap_or(Value::Null),
                );
                o.insert("pool_balance_zat".into(), json!(pool.balance));
            }
        }
        Ok(Value::Object(o))
    }

    async fn yugen_getblockdata(&self, height: i64) -> RpcResult<Value> {
        let (h, record) = self.record_at(height).await?;
        let block = block_at(self, h).await?;
        let (transfers, bundles) = block_data(&self.network, &block, h, &record);
        let transfers: Vec<Value> = transfers
            .iter()
            .enumerate()
            .map(|(i, (txid, bytes))| {
                json!({"txid": txid.to_string(), "index_in_block": i, "transfer": raw_hex(bytes)})
            })
            .collect();
        Ok(json!({
            "height": h.0,
            "hash": display(record.hash),
            "tree_size_before": record.tree_size_before,
            "root_after": raw_hex(&record.root_after),
            "pool_balance_before_zat": record.balance_before,
            "pool_balance_after_zat": record.balance_after,
            "transfers": transfers,
            "bundles": bundles,
        }))
    }

    async fn yugen_getanchor(&self, height: i64) -> RpcResult<Value> {
        let (h, record) = self.record_at(height).await?;
        Ok(json!({
            "height": h.0,
            "root": raw_hex(&record.root_after),
            "block_hash": raw_hex(&record.hash),
            "grid": h.0 % 16 == 0,
        }))
    }

    async fn gettransferstatus(&self, nf: String) -> RpcResult<Value> {
        // ycashd's ParseHex stops at the first non-hex pair: anything but 32 bytes is refused.
        let nf: [u8; 32] = hex::decode(&nf)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| invalid("nf1: 32 bytes hex"))?;
        if let ReadResponse::YugenNullifierHeight(Some(height)) =
            self.read(ReadRequest::YugenNullifierHeight(nf)).await?
        {
            return Ok(json!({"state": "mined", "height": height}));
        }
        for tx in crate::mempool::transactions().await {
            if let Some(nfs) = leaf_nullifiers(tx.transaction.transaction()) {
                // Either spend: a dummy can be the second.
                if nfs[0] == nf || nfs[1] == nf {
                    return Ok(json!({
                        "state": "mempool",
                        "txid": tx.transaction.id().mined_id().to_string(),
                    }));
                }
            }
        }
        Ok(json!({"state": "unknown"}))
    }

    async fn submittransfer(&self, request: Value) -> RpcResult<Value> {
        let Value::Object(req) = request else {
            return Err(rpc_error(
                LegacyCode::Misc,
                "submittransfer {\"tx\": hex, \"route\": \"leaf\"}",
            ));
        };
        let route = match req.get("route") {
            None => "leaf",
            Some(Value::String(route)) => route.as_str(),
            Some(_) => {
                return Err(rpc_error(
                    LegacyCode::Type,
                    "JSON value is not a string as expected",
                ))
            }
        };
        if route != "leaf" {
            return Err(invalid("only the leaf route is served on this node"));
        }
        let Some(Value::String(tx_hex)) = req.get("tx") else {
            return Err(rpc_error(
                LegacyCode::Type,
                "JSON value is not a string as expected",
            ));
        };
        let txid = send_raw(tx_hex.clone(), false).await?;
        let mut o = serde_json::Map::new();
        o.insert("txid".into(), json!(txid));
        if let Some(nfs) = decode_tx(tx_hex).as_ref().and_then(leaf_nullifiers) {
            o.insert("nf1".into(), json!(raw_hex(&nfs[0])));
        }
        Ok(Value::Object(o))
    }

    async fn submitbundle(&self, request: Value) -> RpcResult<Value> {
        let Value::Object(req) = request else {
            return Err(rpc_error(
                LegacyCode::Misc,
                "submitbundle {\"tx\": hex, \"proofs\": [proof_a hex, proof_b hex]}",
            ));
        };
        let Some(Value::String(tx_hex)) = req.get("tx") else {
            return Err(invalid("tx: hex"));
        };
        // ycashd ignores DecodeHexTx's answer: a transaction that does not decode is no bundle.
        let tx = decode_tx(tx_hex)
            .filter(|tx| tx.yugen().is_some_and(|f| f.is_bundle()))
            .ok_or_else(|| invalid("not a Yugen bundle transaction"))?;
        let proofs = match req.get("proofs") {
            Some(Value::Array(p)) if p.len() == 2 => p,
            _ => return Err(invalid("proofs: two hex strings (System A, System B)")),
        };
        let mut bytes = Vec::with_capacity(2);
        for p in proofs {
            let Some(text) = p.as_str().filter(|t| is_hex(t)) else {
                return Err(invalid("proof is not hex"));
            };
            let proof = hex::decode(text).map_err(|_| invalid("proof is not hex"))?;
            if proof.len() as u64 > kogany_yugen::yugen_ref::params::PROOF_BYTES_MAX {
                return Err(invalid("proof too long"));
            }
            bytes.push(proof);
        }
        let hash = tx.hash();
        let records = tx
            .yugen()
            .and_then(|f| kogany_yugen::bundle::decode(&f.transfer).ok())
            .map_or(0, |b| b.records.len());
        // Idempotent: the identical transaction already pooled (a retry after a lost reply) is
        // accepted again; a different one spending the same nullifiers is still refused.
        let pooled = crate::mempool::transactions()
            .await
            .iter()
            .any(|t| t.transaction.id().mined_id() == hash);
        let txid = if pooled {
            hash.to_string()
        } else {
            zakura_consensus::transaction::yugen_mempool::put_proofs(hash, bytes);
            // allowhighfees, as ycashd's submitbundle: a bundle's fee is the sum of its transfers'
            // fees, each checked against its fee class, so -maxtxfee (a guard on one sender's own
            // transaction) does not apply to it: 100 transfers would pass any single-transaction cap.
            match send_raw(tx_hex.clone(), true).await {
                Ok(txid) => txid,
                Err(error) => return Err(self.mined_bundle_reason(&tx, error).await),
            }
        };
        Ok(json!({"accepted": true, "txid": txid, "transfers": records}))
    }

    async fn yugen_checktransfer(&self, request: Value) -> RpcResult<Value> {
        use zakura_state::yugen::YugenTrialOutcome;
        let Value::Object(req) = request else {
            return Err(rpc_error(
                LegacyCode::Misc,
                "yugen_checktransfer {\"tx\": hex, \"route\": \"leaf\"|\"deposit\", \"checks\": \"all\"|\"cheap\"|\"proofs\"}",
            ));
        };
        // ycash6: `tx` and `route` are both required strings (-8).
        let Some(Value::String(tx_hex)) = req.get("tx") else {
            return Err(invalid("tx: hex"));
        };
        let deposit = match req.get("route") {
            Some(Value::String(route)) if route == "leaf" => false,
            Some(Value::String(route)) if route == "deposit" => true,
            _ => return Err(invalid("route: \"leaf\" or \"deposit\"")),
        };
        let checks = Checks::parse(req.get("checks"))?;
        let tx = decode_tx(tx_hex).ok_or_else(|| refusal("TX decode failed"))?;
        let Some(nfs) = leaf_nullifiers(&tx) else {
            return Err(refusal("not a Yugen leaf transaction"));
        };
        let field = tx.yugen().expect("a leaf has a Yugen field");
        let transfer =
            kogany_yugen::leaf::decode_transfer(&field.transfer).map_err(|r| refusal(r.reason))?;
        let has_inputs = !tx.inputs().is_empty();
        if deposit && (transfer.value_balance >= 0 || !has_inputs) {
            return Err(refusal("not-a-deposit"));
        }
        // Admit first: "all" holds the one slot as before; "cheap" and "proofs" run outside it.
        let mut worker = None;
        match checks {
            Checks::All => worker = Some(Guard::Slot(CheckSlot::try_take().ok_or_else(busy)?)),
            Checks::Cheap => {
                let rate = zakura_consensus::yugen_check_cheap_rate();
                if !CHEAP_BUCKET.take(now_micros(), rate) {
                    return Err(busy());
                }
            }
            Checks::Proofs => {
                worker = Some(Guard::Worker(
                    ProofWorker::try_take(zakura_consensus::yugen_check_workers())
                        .ok_or_else(busy)?,
                ))
            }
        }
        let tx = Arc::new(tx);
        // ycashd `PreCheckMempoolTx`: the anchor, the chain's nullifiers.
        let trial = match self
            .read(ReadRequest::YugenMempoolTrial(tx.clone()))
            .await
            .map_err(|_| refusal("yugen-state-unavailable"))?
        {
            ReadResponse::YugenMempoolTrial(trial) => trial,
            _ => return Err(refusal("yugen-state-unavailable")),
        };
        // ycashd's order: the activation, the expiry (`ContextualCheckTransaction`), then
        // `PreCheckMempoolTx`. So an expired transaction is `anchor-window` whatever else it fails.
        if trial.outcome != YugenTrialOutcome::NotYugen
            && trial
                .tip
                .and_then(|(tip, _)| tip.next().ok())
                .is_some_and(|next| expired(tx.expiry_height(), next))
        {
            return Err(refusal("tx-overwinter-expired"));
        }
        let leaf_anchor = match &trial.outcome {
            YugenTrialOutcome::NotYugen => return Err(refusal("bad-yugen-tx-before-activation")),
            YugenTrialOutcome::PreCheck(reason) => return Err(refusal(reason)),
            YugenTrialOutcome::Pass { leaf_anchor, .. } => *leaf_anchor,
            _ => None,
        };
        // The mempool's nullifiers.
        let pool = crate::mempool::transactions().await;
        let txid = tx.hash();
        if pool.iter().any(|t| t.transaction.id().mined_id() == txid) {
            return Err(refusal("txn-already-in-mempool"));
        }
        if pool.iter().any(|t| {
            all_nullifiers(t.transaction.transaction())
                .iter()
                .any(|nf| nfs.contains(nf))
        }) {
            return Err(refusal("bad-yugen-nullifier-in-mempool"));
        }
        if let Some((tip_height, _)) = trial.tip {
            let next = tip_height
                .next()
                .map_err(|_| refusal("yugen-state-unavailable"))?;
            if expiring_soon(tx.expiry_height(), next) {
                return Err(refusal("tx-expiring-soon"));
            }
            if !deposit {
                self.check_leaf_inputs(&tx, &pool, next).await?;
            }
        }
        if deposit {
            let (Some((tip_height, _)), Some((anchor_height, anchor))) = (trial.tip, leaf_anchor)
            else {
                // The trial refused it: its reason follows from the full check below.
                return self.finish(&tx, nfs, &trial, checks, worker).await;
            };
            let height = tip_height
                .next()
                .map_err(|_| refusal("yugen-state-unavailable"))?;
            let mut inputs = Vec::new();
            for input in tx.inputs() {
                let zakura_chain::transparent::Input::PrevOut {
                    outpoint,
                    unlock_script,
                    ..
                } = input
                else {
                    return Err(refusal("bad-yugen-bundle-deposit-coin"));
                };
                if crate::mempool::spender_in(&pool, outpoint).is_some() {
                    return Err(refusal("bad-yugen-bundle-deposit-in-mempool"));
                }
                let utxo = match self
                    .read(ReadRequest::UnspentBestChainUtxo(*outpoint))
                    .await
                    .map_err(|_| refusal("yugen-state-unavailable"))?
                {
                    ReadResponse::UnspentBestChainUtxo(Some(utxo)) => {
                        Some((utxo.from_coinbase, utxo.output))
                    }
                    _ => None,
                };
                let in_mempool = crate::mempool::output_in(&pool, outpoint).is_some();
                let output = deposit_coin(utxo, in_mempool).map_err(refusal)?;
                inputs.push(DepositInput {
                    prevout: kogany_yugen::yugen_ref::bundle::Outpoint {
                        txid: outpoint.hash.0,
                        index: outpoint.index,
                    },
                    script_sig: unlock_script.as_raw_bytes().to_vec(),
                    lock_script: output.lock_script.as_raw_bytes().to_vec(),
                    value: u64::try_from(i64::from(output.value)).unwrap_or_default(),
                });
            }
            let branch_id = NetworkUpgrade::current(&self.network, height)
                .branch_id_on(&self.network)
                .map(u32::from)
                .unwrap_or_default();
            let net = network_byte(&self.network);
            let vout = {
                use zakura_chain::serialization::ZcashSerialize;
                tx.outputs()
                    .to_vec()
                    .zcash_serialize_to_vec()
                    .expect("serializing to a vector never fails")
            };
            let transfer_hash = kogany_yugen::yugen_ref::transfer::transfer_hash(
                &transfer,
                &kogany_yugen::yugen_ref::transfer::TxContext {
                    branch_id,
                    network: net,
                    anchor_height,
                    anchor_root: anchor.root,
                    anchor_block_hash: anchor.block_hash,
                    vout,
                },
            );
            let outputs: Vec<i64> = tx.outputs().iter().map(|o| i64::from(o.value)).collect();
            check_deposit_inputs(
                &transfer_hash,
                branch_id,
                net,
                &self.network,
                height,
                &inputs,
                &outputs,
                transfer.value_balance,
            )
            .map_err(refusal)?;
        }
        self.finish(&tx, nfs, &trial, checks, worker).await
    }
}

impl<Tip> YugenRpcImpl<Tip>
where
    Tip: ChainTip + Clone + Send + Sync + 'static,
{
    /// kogany (Y13, KY-23): `sendrawtransaction`'s `-27 "transaction already in block chain"`
    /// for a bundle in the best chain, answered as ycashd answers it. ycashd says `-27` only when
    /// the transaction has an unspent output (`fHaveChain`, ycash6 `src/rpc/rawtransaction.cpp`
    /// `sendrawtransaction`); otherwise `AcceptToMemoryPool` refuses it in
    /// `PreCheckMempoolTx` (the anchors, then the chain's nullifiers: a mined bundle's are
    /// spent). Any other error, or a pre-check that passes, is returned unchanged.
    /// The mempool check (anchor, the chain's nullifiers, the pool rules, both wallet proofs
    /// through the leaf verifier), as the node's own candidate: no cache, no budget, nothing
    /// pooled or relayed.
    /// Route `leaf`'s transparent inputs, as ycash6 checks them: no input spent by the mempool
    /// (`txn-mempool-conflict`), each coin in the chain-plus-mempool view
    /// (`bad-txns-inputs-missingorspent`), and each script under the standard and vault flags at
    /// `next` (ZIP-243).
    async fn check_leaf_inputs(
        &self,
        tx: &Arc<Transaction>,
        pool: &[zakura_chain::transaction::VerifiedUnminedTx],
        next: Height,
    ) -> RpcResult<()> {
        if tx.inputs().is_empty() {
            return Ok(());
        }
        let mut spent = Vec::new();
        for input in tx.inputs() {
            let Some(outpoint) = input.outpoint() else {
                return Err(refusal("bad-txns-inputs-missingorspent"));
            };
            if crate::mempool::spender_in(pool, &outpoint).is_some() {
                return Err(refusal("txn-mempool-conflict"));
            }
            let output = match self
                .read(ReadRequest::UnspentBestChainUtxo(outpoint))
                .await
                .map_err(|_| refusal("yugen-state-unavailable"))?
            {
                ReadResponse::UnspentBestChainUtxo(Some(utxo)) => Some(utxo.output),
                _ => crate::mempool::output_in(pool, &outpoint),
            };
            spent.push(output.ok_or_else(|| refusal("bad-txns-inputs-missingorspent"))?);
        }
        let vault_state: Option<zakura_script::VaultStateSnapshot> =
            match self.read(ReadRequest::BestChainVaultSnapshot).await {
                Ok(ReadResponse::VaultSnapshot(Some(v))) => Some(v.state),
                _ => None,
            };
        let nu = NetworkUpgrade::current(&self.network, next);
        let cached = zakura_script::CachedFfiTransaction::new_on(
            &self.network,
            tx.clone(),
            Arc::new(spent),
            nu,
        )
        .map_err(|e| refusal_with("mandatory-script-verify-flag-failed", &e.to_string()))?;
        let context = zakura_script::ScriptContext::new(self.network.clone(), next, vault_state)
            .with_standard_policy();
        for i in 0..cached.inputs().len() {
            cached
                .is_valid_in(i, &context)
                .map_err(|e| refusal_with("mandatory-script-verify-flag-failed", &e.to_string()))?;
        }
        Ok(())
    }

    /// The last step: `"cheap"` answers the trial's pool-rule verdict; `"all"` and `"proofs"`
    /// run the full check (the proofs on a blocking thread, `"proofs"` holding its worker).
    async fn finish(
        &self,
        tx: &Arc<Transaction>,
        nfs: [[u8; 32]; 2],
        trial: &zakura_state::yugen::YugenMempoolTrial,
        checks: Checks,
        worker: Option<Guard>,
    ) -> RpcResult<Value> {
        let mut result = if checks == Checks::Cheap {
            drop(worker);
            trial_verdict(trial)?;
            json!({"ok": true, "nf1": raw_hex(&nfs[0])})
        } else {
            // A non-Yugen transaction never gets here: the handler answers the trial's
            // `NotYugen` before `finish` in every mode, so "proofs" does not rely on
            // `yugen_mempool::check`, which returns `Ok` for one (yugen_mempool.rs:275).
            self.full_check(tx, nfs, worker).await?
        };
        result["checks"] = json!(checks.name());
        Ok(result)
    }

    /// The full check runs in its own task, which owns `guard` (the `"all"` slot or the
    /// `"proofs"` worker): the proofs run on a blocking thread that cannot be cancelled, so the
    /// guard is released only when the verification really ends, even when the client goes
    /// away or the wait below times out. The RPC waits at most the mempool verification timeout
    /// (`-yugenmempoolverifytimeout`); after it, `node-fault` while the work finishes behind.
    async fn full_check(
        &self,
        tx: &Arc<Transaction>,
        nfs: [[u8; 32]; 2],
        guard: Option<Guard>,
    ) -> RpcResult<Value> {
        let unmined = zakura_chain::transaction::UnminedTx::from(tx.clone());
        let state = self.read_state.clone();
        let work = tokio::spawn(async move {
            let verdict =
                zakura_consensus::transaction::yugen_mempool::check(state, &unmined, None, 0).await;
            drop(guard);
            verdict
        });
        let verdict = match tokio::time::timeout(
            zakura_consensus::yugen_mempool_verify_timeout(),
            work,
        )
        .await
        {
            Ok(Ok(verdict)) => verdict,
            Ok(Err(e)) => return Err(refusal_with("yugen-verifier-failed", &e.to_string())),
            Err(_) => return Err(refusal_with("yugen-verifier-failed", "timeout")),
        };
        verdict.map_err(|r| match r.error {
            zakura_consensus::error::TransactionError::YugenRejected { reason, .. } => {
                refusal(reason)
            }
            // Not a verdict on the transfer: the node failed (ycash6 maps these to node-fault).
            other => refusal_with("yugen-verifier-failed", &other.to_string()),
        })?;
        Ok(json!({"ok": true, "nf1": raw_hex(&nfs[0])}))
    }

    async fn mined_bundle_reason(&self, tx: &Transaction, error: ErrorObject) -> ErrorObject {
        if error.code() != LegacyCode::VerifyAlreadyInChain as i32 {
            return error;
        }
        for index in 0..tx.outputs().len() {
            let Ok(index) = u32::try_from(index) else {
                return error;
            };
            let outpoint = zakura_chain::transparent::OutPoint {
                hash: tx.hash(),
                index,
            };
            match self.read(ReadRequest::UnspentBestChainUtxo(outpoint)).await {
                Ok(ReadResponse::UnspentBestChainUtxo(None)) => {}
                _ => return error,
            }
        }
        match self
            .read(ReadRequest::YugenMempoolTrial(Arc::new(tx.clone())))
            .await
        {
            Ok(ReadResponse::YugenMempoolTrial(zakura_state::yugen::YugenMempoolTrial {
                outcome: zakura_state::yugen::YugenTrialOutcome::PreCheck(reason),
                ..
            })) => rpc_error(LegacyCode::VerifyRejected, format!("16: {reason}")),
            _ => error,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_is_ycashd_is_hex() {
        assert!(is_hex("00ff"));
        assert!(!is_hex(""));
        assert!(!is_hex("0"));
        assert!(!is_hex("zz"));
    }

    /// A read state with one Yugen record at height 32 and one spent nullifier.
    fn rpc() -> YugenRpcImpl<zakura_chain::chain_tip::NoChainTip> {
        let state = tower::service_fn(|request: ReadRequest| async move {
            Ok::<_, BoxError>(match request {
                ReadRequest::YugenBlockRecord(Height(32)) => {
                    let mut record = kogany_yugen::state::BlockRecord::default();
                    record.hash[0] = 0xab;
                    record.root_after[0] = 0xcd;
                    ReadResponse::YugenBlockRecord(Some(record))
                }
                ReadRequest::YugenBlockRecord(_) => ReadResponse::YugenBlockRecord(None),
                ReadRequest::YugenNullifierHeight(nf) => {
                    ReadResponse::YugenNullifierHeight((nf == [7; 32]).then_some(40))
                }
                ReadRequest::YugenSnapshot { .. } => ReadResponse::YugenSnapshot(None),
                _ => return Err("unexpected request".into()),
            })
        });
        YugenRpcImpl::new(
            Network::new_regtest(Default::default()),
            zakura_chain::chain_tip::NoChainTip,
            BoxCloneSyncService::new(state),
        )
    }

    #[tokio::test]
    async fn getinfo_has_ycashd_fields_in_order() {
        let info = rpc().yugen_getinfo().await.expect("the mock answers");
        let keys: Vec<&str> = info
            .as_object()
            .expect("object")
            .keys()
            .map(|k| k.as_str())
            .collect();
        assert_eq!(
            keys,
            [
                "rpcversion",
                "active",
                "activation_height",
                "branch_id",
                "network",
                "tip_height",
                "anchor_window",
                "anchor_grid",
                "pool_cap_zat",
                "pool_cap_next_zat"
            ]
        );
        assert_eq!(info["pool_cap_zat"], 100_000_000_000_000i64);
        assert_eq!(info["pool_cap_next_zat"], 100_000_000_000_000i64);
        assert_eq!(info["rpcversion"], 15);
        assert_eq!(info["network"], 2);
        assert_eq!(info["anchor_window"], 96);
    }

    #[tokio::test]
    async fn anchor_and_missing_height() {
        let rpc = rpc();
        let a = rpc.yugen_getanchor(32).await.expect("a record at 32");
        assert_eq!(a["height"], 32);
        assert_eq!(a["grid"], true);
        assert!(a["block_hash"]
            .as_str()
            .is_some_and(|h| h.starts_with("ab")));
        assert!(a["root"]
            .as_str()
            .is_some_and(|h| h.len() == 96 && h.starts_with("cd")));
        for h in [31, -1] {
            let e = rpc.yugen_getanchor(h).await.expect_err("no record");
            assert_eq!(e.code(), -8);
            assert_eq!(
                e.message(),
                "no Yugen state at that height (below activation or above the tip)"
            );
        }
    }

    #[tokio::test]
    async fn transfer_status() {
        let rpc = rpc();
        let mined = rpc
            .gettransferstatus("07".repeat(32))
            .await
            .expect("hex nf");
        assert_eq!(mined, json!({"state": "mined", "height": 40}));
        let unknown = rpc
            .gettransferstatus("08".repeat(32))
            .await
            .expect("hex nf");
        assert_eq!(unknown, json!({"state": "unknown"}));
        let bad = rpc.gettransferstatus("07".into()).await.expect_err("short");
        assert_eq!((bad.code(), bad.message()), (-8, "nf1: 32 bytes hex"));
    }

    #[tokio::test]
    async fn submit_refusals_are_ycashd_s() {
        let rpc = rpc();
        let e = rpc
            .submittransfer(json!({"tx": "00", "route": "bundle"}))
            .await
            .expect_err("route");
        assert_eq!(
            (e.code(), e.message()),
            (-8, "only the leaf route is served on this node")
        );
        let e = rpc
            .submitbundle(json!({"proofs": []}))
            .await
            .expect_err("tx");
        assert_eq!((e.code(), e.message()), (-8, "tx: hex"));
        let e = rpc
            .submitbundle(json!({"tx": "00"}))
            .await
            .expect_err("not a bundle");
        assert_eq!(
            (e.code(), e.message()),
            (-8, "not a Yugen bundle transaction")
        );
    }

    /// Bundler-first: `yugen_checktransfer`'s parameter refusals.
    #[tokio::test]
    async fn checktransfer_dispatch() {
        let rpc = rpc();
        let e = rpc
            .yugen_checktransfer(json!({"tx": "00", "route": "bundle"}))
            .await
            .expect_err("route");
        assert_eq!(
            (e.code(), e.message()),
            (-8, "route: \"leaf\" or \"deposit\"")
        );
        let e = rpc
            .yugen_checktransfer(json!({"route": "leaf"}))
            .await
            .expect_err("tx");
        assert_eq!((e.code(), e.message()), (-8, "tx: hex"));
        // A missing or non-string route is -8 (ycash6), never a default.
        for req in [json!({"tx": "00"}), json!({"tx": "00", "route": 1})] {
            let e = rpc.yugen_checktransfer(req).await.expect_err("route");
            assert_eq!(
                (e.code(), e.message()),
                (-8, "route: \"leaf\" or \"deposit\"")
            );
        }
        let e = rpc
            .yugen_checktransfer(json!({"tx": "00", "route": "deposit"}))
            .await
            .expect_err("decode");
        assert_eq!(
            (e.code(), e.message()),
            (-26, "malformed: TX decode failed")
        );
        let e = rpc.yugen_checktransfer(json!([])).await.expect_err("shape");
        assert_eq!(e.code(), -1);
    }

    /// Admit first: `checks` is `"all"` (default), `"cheap"` or `"proofs"`; anything else is -8.
    #[tokio::test]
    async fn checktransfer_checks_parameter() {
        let rpc = rpc();
        for bad in [json!("bogus"), json!(1), json!(null), json!("ALL")] {
            let e = rpc
                .yugen_checktransfer(json!({"tx": "00", "route": "leaf", "checks": bad}))
                .await
                .expect_err("checks");
            assert_eq!(
                (e.code(), e.message()),
                (-8, "checks: \"all\", \"cheap\" or \"proofs\"")
            );
        }
        assert_eq!(Checks::parse(None).unwrap(), Checks::All);
        for (s, c) in [
            ("all", Checks::All),
            ("cheap", Checks::Cheap),
            ("proofs", Checks::Proofs),
        ] {
            assert_eq!(Checks::parse(Some(&json!(s))).unwrap(), c);
            assert_eq!(c.name(), s);
        }
    }

    /// The check slot and the worker pool are the process's: these tests take turns.
    static SLOTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// The `"proofs"` worker pool: 0 workers is always busy; `n` at once, then busy.
    #[test]
    fn proof_workers_are_bounded() {
        let _serial = SLOTS.blocking_lock();
        assert!(ProofWorker::try_take(0).is_none());
        let a = ProofWorker::try_take(2).expect("one");
        let b = ProofWorker::try_take(2).expect("two");
        assert!(ProofWorker::try_take(2).is_none());
        drop(a);
        let c = ProofWorker::try_take(2).expect("freed");
        drop((b, c));
        assert!(ProofWorker::try_take(0).is_none());
    }

    /// The `"cheap"` budget: a burst of `rate`, then empty, refilled with time.
    #[test]
    fn cheap_bucket_rate() {
        let b = CheckBucket::new();
        for _ in 0..3 {
            assert!(b.take(0, 3));
        }
        assert!(!b.take(0, 3));
        assert!(b.take(20_000_000, 3));
        assert!(!b.take(20_000_000, 3));
    }

    /// The leaf-plain vector of ycash6's shared vectors.
    fn leaf_hex() -> String {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/yugen/yv/transactions.json");
        let doc: Value = serde_json::from_slice(&std::fs::read(path).expect("read")).expect("JSON");
        doc["transactions"]
            .as_array()
            .expect("transactions")
            .iter()
            .find(|v| v["name"] == "leaf-plain")
            .expect("the vector")["encoding"]
            .as_str()
            .expect("hex")
            .to_owned()
    }

    /// A read state answering every trial with `outcome` at height 40.
    fn trial_rpc(
        outcome: zakura_state::yugen::YugenTrialOutcome,
    ) -> YugenRpcImpl<zakura_chain::chain_tip::NoChainTip> {
        gated_trial_rpc(outcome, None)
    }

    /// A trial gate: counts the trial reads; every read after the handler's own (the full
    /// check's) waits for a permit of the semaphore.
    type Gate = (
        Arc<std::sync::atomic::AtomicUsize>,
        Arc<tokio::sync::Semaphore>,
    );

    /// [`trial_rpc`], with the full check's trial reads held by `gate`.
    fn gated_trial_rpc(
        outcome: zakura_state::yugen::YugenTrialOutcome,
        gate: Option<Gate>,
    ) -> YugenRpcImpl<zakura_chain::chain_tip::NoChainTip> {
        let network =
            Network::new_regtest(zakura_chain::parameters::testnet::RegtestParameters::from(
                zakura_chain::parameters::testnet::ConfiguredActivationHeights {
                    vault: Some(16),
                    yugen: Some(32),
                    overwinter: Some(1),
                    sapling: Some(1),
                    blossom: Some(1),
                    heartwood: Some(1),
                    canopy: Some(1),
                    ..Default::default()
                },
            ));
        let net = network.clone();
        let state = tower::service_fn(move |request: ReadRequest| {
            let outcome = outcome.clone();
            let net = net.clone();
            let gate = gate.clone();
            async move {
                Ok::<_, BoxError>(match request {
                    ReadRequest::YugenMempoolTrial(_) => {
                        if let Some((reads, permits)) = gate {
                            if reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst) % 2 == 1 {
                                permits.acquire().await.expect("open").forget();
                            }
                        }
                        ReadResponse::YugenMempoolTrial(zakura_state::yugen::YugenMempoolTrial {
                            network: net,
                            tip: Some((Height(40), block::Hash([9; 32]))),
                            outcome,
                        })
                    }
                    ReadRequest::UnspentBestChainUtxo(_) => {
                        ReadResponse::UnspentBestChainUtxo(None)
                    }
                    ReadRequest::BestChainVaultSnapshot => ReadResponse::VaultSnapshot(None),
                    _ => return Err("unexpected request".into()),
                })
            }
        });
        YugenRpcImpl::new(
            network,
            zakura_chain::chain_tip::NoChainTip,
            BoxCloneSyncService::new(state),
        )
    }

    /// Admit first, parity: the three modes give the same verdict on the same input wherever
    /// the pool rules decide it (the proofs are never reached), and "proofs" with no worker is
    /// `-25` `busy`.
    #[tokio::test]
    async fn checks_modes_give_the_same_verdicts() {
        use zakura_state::yugen::YugenTrialOutcome;
        let _serial = SLOTS.lock().await;
        let tx = leaf_hex();
        for outcome in [
            YugenTrialOutcome::PreCheck("bad-yugen-anchor"),
            YugenTrialOutcome::Refused(kogany_yugen::reject::Reject::consensus(
                "bad-yugen-bundle-skips",
                0,
            )),
            YugenTrialOutcome::NodeFault(String::new()),
            YugenTrialOutcome::NotYugen,
            YugenTrialOutcome::Pass {
                leaf_anchor: None,
                bundle: None,
            },
        ] {
            let rpc = trial_rpc(outcome.clone());
            let mut seen = Vec::new();
            for checks in ["all", "cheap", "proofs"] {
                let e = rpc
                    .yugen_checktransfer(json!({"tx": tx, "route": "leaf", "checks": checks}))
                    .await
                    .expect_err("refused");
                seen.push((e.code(), e.message().to_owned()));
            }
            assert!(seen.iter().all(|s| *s == seen[0]), "{outcome:?}: {seen:?}");
            assert_ne!(seen[0].0, -25, "{outcome:?}");
            // The default is "all".
            let e = rpc
                .yugen_checktransfer(json!({"tx": tx, "route": "leaf"}))
                .await
                .expect_err("refused");
            assert_eq!((e.code(), e.message().to_owned()), seen[0]);
        }
        let _hold: Vec<_> = (0..zakura_consensus::yugen_check_workers())
            .map(|_| ProofWorker::try_take(zakura_consensus::yugen_check_workers()).expect("free"))
            .collect();
        let rpc = trial_rpc(YugenTrialOutcome::NodeFault(String::new()));
        let e = rpc
            .yugen_checktransfer(json!({"tx": tx, "route": "leaf", "checks": "proofs"}))
            .await
            .expect_err("busy");
        assert_eq!((e.code(), e.message()), (-25, "busy"));
    }

    /// A transaction with two faults gets ycashd's first one: the activation, then the expiry
    /// (`ContextualCheckTransaction`), then the anchor and the nullifiers (`PreCheckMempoolTx`).
    /// The trial's tip is 40, so the next block is 41.
    #[tokio::test]
    async fn an_expired_transaction_is_refused_before_its_anchor_and_nullifiers() {
        use zakura_chain::serialization::ZcashSerialize;
        use zakura_state::yugen::YugenTrialOutcome;
        let _serial = SLOTS.lock().await;
        let expiring_at = |height| {
            let mut tx = decode_tx(&leaf_hex()).expect("decodes");
            *tx.expiry_height_mut() = Height(height);
            hex::encode(tx.zcash_serialize_to_vec().expect("serializes"))
        };
        let spent = YugenTrialOutcome::PreCheck("bad-yugen-nullifier-spent");
        let anchor = YugenTrialOutcome::PreCheck("bad-yugen-anchor");
        let expired = "anchor-window: tx-overwinter-expired";
        for (outcome, expiry, message) in [
            (spent.clone(), 40, expired),
            (anchor.clone(), 40, expired),
            (spent, 41, "spent: bad-yugen-nullifier-spent"),
            (anchor, 41, "anchor-window: bad-yugen-anchor"),
            (
                YugenTrialOutcome::NotYugen,
                40,
                "not-active: bad-yugen-tx-before-activation",
            ),
        ] {
            let e = trial_rpc(outcome.clone())
                .yugen_checktransfer(
                    json!({"tx": expiring_at(expiry), "route": "leaf", "checks": "cheap"}),
                )
                .await
                .expect_err("refused");
            assert_eq!(
                (e.code(), e.message()),
                (-26, message),
                "{outcome:?} {expiry}"
            );
        }
    }

    /// Real proofs reached: with the trial passing on an anchor, "all" and "proofs" both run
    /// the leaf verifier on leaf-plain's proof bytes and give the same verdict. leaf-plain
    /// carries no anchor (no height, root, block hash or registry root) and its proofs are
    /// fillers (300 + 500 bytes, made for no anchor), so the verdict is `bad-yugen-proof`; an
    /// accepting case needs a vector with real proofs and the anchor they were made against.
    /// A tampered proof (one byte of proof A flipped) is refused the same in both.
    #[tokio::test]
    async fn checks_all_and_proofs_agree_on_the_proofs() {
        use zakura_state::yugen::YugenTrialOutcome;
        let _serial = SLOTS.lock().await;
        let anchor = kogany_yugen::state::AnchorRecord {
            root: [7; 48],
            block_hash: [8; 32],
            reg_root: kogany_yugen::state::registry_root(),
        };
        let rpc = trial_rpc(YugenTrialOutcome::Pass {
            leaf_anchor: Some((32, anchor)),
            bundle: None,
        });
        let plain = leaf_hex();
        let tx = decode_tx(&plain).expect("decodes");
        let field = tx.yugen().expect("a leaf");
        let start = plain
            .find(&hex::encode(&field.proof_a))
            .expect("proof A in the hex");
        let mut tampered = plain.clone().into_bytes();
        tampered[start] = if tampered[start] == b'0' { b'1' } else { b'0' };
        let tampered = String::from_utf8(tampered).expect("hex");
        for tx in [plain, tampered] {
            let mut seen = Vec::new();
            for checks in ["all", "proofs"] {
                let e = rpc
                    .yugen_checktransfer(json!({"tx": tx, "route": "leaf", "checks": checks}))
                    .await
                    .expect_err("refused");
                seen.push((e.code(), e.message().to_owned()));
            }
            assert_eq!(seen[0], seen[1]);
            assert!(seen[0].1.contains("bad-yugen-proof"), "{seen:?}");
        }
    }

    /// A non-Yugen trial outcome: "proofs" answers what "all" does (the handler answers it
    /// before the full check, which would return `Ok`).
    #[tokio::test]
    async fn proofs_answers_not_yugen_like_all() {
        let _serial = SLOTS.lock().await;
        let rpc = trial_rpc(zakura_state::yugen::YugenTrialOutcome::NotYugen);
        let mut seen = Vec::new();
        for checks in ["all", "proofs"] {
            let e = rpc
                .yugen_checktransfer(json!({"tx": leaf_hex(), "route": "leaf", "checks": checks}))
                .await
                .expect_err("refused");
            seen.push((e.code(), e.message().to_owned()));
        }
        assert_eq!(seen[0], seen[1]);
        assert!(
            seen[0].1.contains("bad-yugen-tx-before-activation"),
            "{seen:?}"
        );
    }

    /// Cancelled "proofs" calls keep their workers until the verification really ends: the
    /// limit bounds the work, not the waiting clients.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_proofs_keep_their_workers_until_the_work_ends() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let _serial = SLOTS.lock().await;
        let workers = zakura_consensus::yugen_check_workers() as usize;
        let reads = Arc::new(AtomicUsize::new(0));
        let permits = Arc::new(tokio::sync::Semaphore::new(0));
        let rpc = Arc::new(gated_trial_rpc(
            zakura_state::yugen::YugenTrialOutcome::Pass {
                leaf_anchor: None,
                bundle: None,
            },
            Some((reads.clone(), permits.clone())),
        ));
        // One call at a time into its full check (its second trial read waits at the gate),
        // so the gate's odd reads are always a full check's.
        let mut calls = Vec::new();
        for n in 0..workers {
            let rpc = rpc.clone();
            calls.push(tokio::spawn(async move {
                rpc.yugen_checktransfer(
                    json!({"tx": leaf_hex(), "route": "leaf", "checks": "proofs"}),
                )
                .await
            }));
            while reads.load(Ordering::SeqCst) < 2 * (n + 1) {
                tokio::task::yield_now().await;
            }
        }
        for call in calls {
            call.abort();
            let _ = call.await;
        }
        let busy_now = PROOF_WORKERS_BUSY.load(Ordering::SeqCst) as usize;
        assert_eq!(
            busy_now, workers,
            "cancelled calls still hold their workers"
        );
        let e = rpc
            .yugen_checktransfer(json!({"tx": leaf_hex(), "route": "leaf", "checks": "proofs"}))
            .await
            .expect_err("busy");
        assert_eq!((e.code(), e.message()), (-25, "busy"));
        permits.add_permits(workers);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while PROOF_WORKERS_BUSY.load(Ordering::SeqCst) != 0 {
            assert!(std::time::Instant::now() < deadline, "workers released");
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }

    /// A clock stepping back neither refills nor drains the cheap budget.
    #[test]
    fn cheap_budget_survives_a_clock_step_back() {
        let bucket = CheckBucket::new();
        assert!(bucket.take(1_000_000_000, 2));
        assert!(bucket.take(1_000_000_000, 2));
        assert!(!bucket.take(1_000_000_000, 2));
        // One minute back, then forward 30 s from there: still one token's worth only.
        assert!(!bucket.take(940_000_000, 2));
        assert!(bucket.take(970_000_000, 2));
    }

    /// ycash6's refusal table entries kogany now produces, and internal errors as node-fault.
    #[test]
    fn refusal_table_parity() {
        for (reason, code) in [
            ("tx-expiring-soon", "anchor-window"),
            ("tx-overwinter-expired", "anchor-window"),
            ("bad-txns-inputs-missingorspent", "spent"),
            ("bad-txns-inputs-spent", "spent"),
            ("txn-mempool-conflict", "conflict"),
            ("bad-yugen-not-a-deposit", "wrong-route"),
            ("yugen-verifier-failed", "node-fault"),
            ("mandatory-script-verify-flag-failed", "malformed"),
        ] {
            assert_eq!(refusal_code(reason), code, "{reason}");
        }
        let e = refusal_with("yugen-verifier-failed", "io");
        assert_eq!(
            (e.code(), e.message()),
            (-26, "node-fault: yugen-verifier-failed (io)")
        );
    }

    /// ycashd `IsExpiredTx`, which it checks before `IsExpiringSoonTx`.
    #[test]
    fn expired_threshold() {
        assert!(!expired(None, Height(100)));
        assert!(!expired(Some(Height(0)), Height(100)));
        assert!(expired(Some(Height(99)), Height(100)));
        assert!(!expired(Some(Height(100)), Height(100)));
    }

    /// ycashd `IsExpiringSoonTx` (threshold 3).
    #[test]
    fn expiring_soon_threshold() {
        assert!(!expiring_soon(None, Height(100)));
        assert!(!expiring_soon(Some(Height(0)), Height(100)));
        assert!(expiring_soon(Some(Height(102)), Height(100)));
        assert!(!expiring_soon(Some(Height(103)), Height(100)));
    }

    /// One check at a time: a second caller is `-25` `busy` until the first releases the slot.
    #[test]
    fn one_check_at_a_time() {
        let _serial = SLOTS.blocking_lock();
        let first = CheckSlot::try_take().expect("free");
        assert!(CheckSlot::try_take().is_none());
        let e = busy();
        assert_eq!((e.code(), e.message()), (-25, "busy"));
        drop(first);
        drop(CheckSlot::try_take().expect("free again"));
    }

    /// The refusal codes are the closed set, with their error numbers.
    #[test]
    fn refusal_codes() {
        for (reason, number, message) in [
            ("bad-yugen-anchor", -26, "anchor-window: bad-yugen-anchor"),
            (
                "bad-yugen-nullifier-spent",
                -26,
                "spent: bad-yugen-nullifier-spent",
            ),
            (
                "bad-yugen-nullifier-in-mempool",
                -26,
                "conflict: bad-yugen-nullifier-in-mempool",
            ),
            (
                "txn-already-in-mempool",
                -27,
                "duplicate: txn-already-in-mempool",
            ),
            ("bad-yugen-proof", -26, "bad-proof: bad-yugen-proof"),
            (
                "bad-yugen-tx-before-activation",
                -26,
                "not-active: bad-yugen-tx-before-activation",
            ),
            (
                "yugen-verifier-failed",
                -26,
                "node-fault: yugen-verifier-failed",
            ),
            (
                "bad-yugen-leaf-without-leaffee",
                -26,
                "wrong-route: bad-yugen-leaf-without-leaffee",
            ),
            (
                "bad-yugen-transfer-fee-class",
                -26,
                "fee-too-low: bad-yugen-transfer-fee-class",
            ),
            (
                "bad-yugen-bundle-deposit-unconfirmed",
                -26,
                "deposit-unconfirmed: bad-yugen-bundle-deposit-unconfirmed",
            ),
            (
                "bad-yugen-bundle-deposit-script",
                -26,
                "deposit-script: bad-yugen-bundle-deposit-script",
            ),
            ("bad-yugen-value-cap", -26, "capacity: bad-yugen-value-cap"),
            ("bad-yugen-tree-full", -26, "capacity: bad-yugen-tree-full"),
            ("bad-yugen-turnstile", -26, "malformed: bad-yugen-turnstile"),
        ] {
            let e = refusal(reason);
            assert_eq!((e.code(), e.message()), (number, message));
        }
    }

    /// Item 4: a deposit input must be a confirmed, non-coinbase coin; a mempool-only coin is
    /// `deposit-unconfirmed`, a missing one `spent`.
    #[test]
    fn deposit_coin_must_be_confirmed() {
        let out = zakura_chain::transparent::Output {
            value: zakura_chain::amount::Amount::try_from(5).expect("amount"),
            lock_script: zakura_chain::transparent::Script::new(&[0x51]),
        };
        assert_eq!(
            deposit_coin(Some((false, out.clone())), false),
            Ok(out.clone())
        );
        assert_eq!(
            deposit_coin(Some((false, out.clone())), true),
            Ok(out.clone())
        );
        let code = |r: Result<_, &str>| refusal_code(r.expect_err("refused"));
        assert_eq!(code(deposit_coin(Some((true, out)), false)), "deposit-coin");
        assert_eq!(code(deposit_coin(None, true)), "deposit-unconfirmed");
        assert_eq!(code(deposit_coin(None, false)), "spent");
    }

    /// Bundler-first: a deposit input signing `dep_sighash` is accepted; a signature over
    /// another transfer hash, a non-deposit coin and an unbalanced deposit are refused.
    #[test]
    fn deposit_inputs_sign_dep_sighash() {
        use ripemd::{Digest as _, Ripemd160};
        use secp256k1::{Message, SecretKey};
        use sha2::Sha256;

        let key = SecretKey::from_secret_bytes([0x5d; 32]).expect("valid secret key");
        let pubkey = secp256k1::PublicKey::from_secret_key(&key).serialize();
        let hash: [u8; 20] = Ripemd160::digest(Sha256::digest(pubkey)).into();
        let mut lock = vec![0x76, 0xa9, 0x14];
        lock.extend_from_slice(&hash);
        lock.extend_from_slice(&[0x88, 0xac]);
        let network = Network::Mainnet;
        let (branch, net, th) = (0x1234_5678u32, network_byte(&network), [9u8; 48]);
        let prevout = kogany_yugen::yugen_ref::bundle::Outpoint {
            txid: [3; 32],
            index: 1,
        };
        let input = |signed: &[u8; 48], lock: Vec<u8>| {
            let digest = kogany_yugen::bundle::deposit_sighash(
                branch,
                net,
                signed,
                &[prevout],
                0,
                1_000,
                &lock,
            );
            let der = secp256k1::ecdsa::sign(Message::from_digest(digest), &key)
                .serialize_der()
                .to_vec();
            let mut sig = vec![u8::try_from(der.len() + 1).unwrap()];
            sig.extend_from_slice(&der);
            sig.push(0x01);
            sig.push(33);
            sig.extend_from_slice(&pubkey);
            DepositInput {
                prevout,
                script_sig: sig,
                lock_script: lock,
                value: 1_000,
            }
        };
        let check = |i: DepositInput, outs: &[i64], vb: i64| {
            check_deposit_inputs(&th, branch, net, &network, Height(1), &[i], outs, vb)
        };
        assert_eq!(check(input(&th, lock.clone()), &[100], -900), Ok(()));
        assert_eq!(
            check(input(&[8; 48], lock.clone()), &[100], -900),
            Err("bad-yugen-bundle-deposit-script")
        );
        assert_eq!(
            check(input(&th, lock.clone()), &[100], -800),
            Err("bad-yugen-bundle-deposit-balance")
        );
        assert_eq!(
            check(input(&th, vec![0x51]), &[100], -900),
            Err("bad-yugen-bundle-deposit-coin")
        );
    }

    /// KY-23: `submitbundle` of a mined bundle answers ycashd's `PreCheckMempoolTx` reason in
    /// place of `-27` (a bundle with no unspent output); other errors pass unchanged.
    #[tokio::test]
    async fn a_mined_bundle_resubmitted_gets_ycashd_s_reason() {
        let state = tower::service_fn(|request: ReadRequest| async move {
            Ok::<_, BoxError>(match request {
                ReadRequest::UnspentBestChainUtxo(_) => ReadResponse::UnspentBestChainUtxo(None),
                ReadRequest::YugenMempoolTrial(_) => {
                    ReadResponse::YugenMempoolTrial(zakura_state::yugen::YugenMempoolTrial {
                        network: Network::new_regtest(Default::default()),
                        tip: None,
                        outcome: zakura_state::yugen::YugenTrialOutcome::PreCheck(
                            "bad-yugen-nullifier-spent",
                        ),
                    })
                }
                _ => return Err("unexpected request".into()),
            })
        });
        let rpc = YugenRpcImpl::new(
            Network::new_regtest(Default::default()),
            zakura_chain::chain_tip::NoChainTip,
            BoxCloneSyncService::new(state),
        );
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/yugen/yv/transactions.json");
        let doc: Value = serde_json::from_slice(&std::fs::read(path).expect("read")).expect("JSON");
        let hex_text = doc["transactions"]
            .as_array()
            .expect("transactions")
            .iter()
            .find(|v| v["name"] == "bundle-plain")
            .and_then(|v| v["encoding"].as_str())
            .expect("the bundle vector");
        let tx = decode_tx(hex_text).expect("the vector parses");
        let in_chain = rpc_error(
            LegacyCode::VerifyAlreadyInChain,
            "transaction already in block chain",
        );
        let e = rpc.mined_bundle_reason(&tx, in_chain).await;
        assert_eq!(
            (e.code(), e.message()),
            (-26, "16: bad-yugen-nullifier-spent")
        );
        let other = rpc_error(LegacyCode::VerifyRejected, "16: bad-yugen-anchor");
        let e = rpc.mined_bundle_reason(&tx, other).await;
        assert_eq!((e.code(), e.message()), (-26, "16: bad-yugen-anchor"));
    }

    /// `submitbundle` hands the bundle to `sendrawtransaction` with `allowhighfees`: a bundle's fee
    /// is the sum of its transfers' fees and is not held to `-maxtxfee` (ycashd's submitbundle).
    #[tokio::test]
    async fn submitbundle_allows_high_fees() {
        use std::sync::Mutex;
        static SEEN: Mutex<Vec<bool>> = Mutex::new(Vec::new());
        set_send_raw(Arc::new(|_hex: String, allow_high_fees: bool| {
            SEEN.lock().expect("lock").push(allow_high_fees);
            Box::pin(async { Ok("00".repeat(32)) })
        }));
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/yugen/yv/transactions.json");
        let doc: Value = serde_json::from_slice(&std::fs::read(path).expect("read")).expect("JSON");
        let hex_text = doc["transactions"]
            .as_array()
            .expect("transactions")
            .iter()
            .find(|v| v["name"] == "bundle-plain")
            .and_then(|v| v["encoding"].as_str())
            .expect("the bundle vector");
        let r = rpc()
            .submitbundle(json!({"tx": hex_text, "proofs": ["00", "00"]}))
            .await
            .expect("accepted");
        assert_eq!(r["accepted"], json!(true));
        assert_eq!(*SEEN.lock().expect("lock"), vec![true]);
    }

    #[test]
    fn network_bytes() {
        assert_eq!(network_byte(&Network::Mainnet), 0);
        assert_eq!(network_byte(&Network::new_regtest(Default::default())), 2);
    }
}

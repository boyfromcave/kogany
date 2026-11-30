//! The Yugen RPCs (kogany Yugen M5, package Y11; rpcversion 12, decision Y-6; 13 since the free-movement release: pool_cap_zat, pool_cap_next_zat, yugenrun, yugenwithheld): `yugen_getinfo`,
//! `yugen_getblockdata`, `yugen_getanchor`, `gettransferstatus`, `submittransfer` and
//! `submitbundle`, with ycashd's shapes and errors (`ycash6 src/rpc/yugen.cpp`,
//! `doc/yugen-node.md`).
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
    serialization::ZcashDeserialize,
    transaction::{self, Transaction},
};
use zakura_rpc::server::{
    error::LegacyCode,
    jsonrpc::{ErrorObject, RpcResult},
};
use zakura_state::{BoxError, HashOrHeight, ReadRequest, ReadResponse};

use crate::json::{raw_hex, rpc_error, Yec};

/// ycashd's `YUGEN_RPC_VERSION`.
pub const YUGEN_RPC_VERSION: i64 = 13;

/// The read state service the calls read.
pub type ReadStateService = BoxCloneSyncService<ReadRequest, ReadResponse, BoxError>;

/// The node's `sendrawtransaction`: the raw transaction's hex in, its txid (display hex) or the
/// call's error out.
pub type SendRaw =
    Arc<dyn Fn(String) -> Pin<Box<dyn Future<Output = RpcResult<String>> + Send>> + Send + Sync>;

static SEND_RAW: OnceLock<SendRaw> = OnceLock::new();

/// Gives the write calls the node's `sendrawtransaction`. The first call wins; without one they
/// answer ycashd's "not available" internal error.
pub fn set_send_raw(send: SendRaw) {
    let _ = SEND_RAW.set(send);
}

async fn send_raw(hex: String) -> RpcResult<String> {
    match SEND_RAW.get() {
        Some(send) => send(hex).await,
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
async fn block_at<Tip>(rpc: &YugenRpcImpl<Tip>, height: Height) -> RpcResult<Arc<block::Block>>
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
    block: &block::Block,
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
    for tx in &block.transactions {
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
            .yugen_proofs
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
    Transaction::zcash_deserialize(&*bytes).ok()
}

/// ycashd `IsHex`: an even, non-zero number of hex digits.
fn is_hex(text: &str) -> bool {
    !text.is_empty() && text.len().is_multiple_of(2) && text.bytes().all(|c| c.is_ascii_hexdigit())
}

fn invalid(message: &str) -> ErrorObject {
    rpc_error(LegacyCode::InvalidParameter, message)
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
        let txid = send_raw(tx_hex.clone()).await?;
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
            match send_raw(tx_hex.clone()).await {
                Ok(txid) => txid,
                Err(error) => return Err(self.mined_bundle_reason(&tx, error).await),
            }
        };
        Ok(json!({"accepted": true, "txid": txid, "transfers": records}))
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
        assert_eq!(info["rpcversion"], 13);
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

    #[test]
    fn network_bytes() {
        assert_eq!(network_byte(&Network::Mainnet), 0);
        assert_eq!(network_byte(&Network::new_regtest(Default::default())), 2);
    }
}

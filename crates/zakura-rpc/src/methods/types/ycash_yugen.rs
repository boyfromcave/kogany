// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! Yugen (beta6): the read-only `yugen` object of a verbose Yugen transaction
//! (`getrawtransaction 1`, `getblock 2`) as ycashd writes it (`ycash6 src/rpc/yugen.cpp`
//! `YugenTxToJSON`, `doc/yugen-node.md` "The yugen object", Y-RPC-TX), and as the explorer's
//! decoder reads it (Inzyght `src/yugen/YugenDecode.h`). The shared vector is
//! `testdata/yugen/rpc/yugen_rpc_decode.json` (ycash6 `src/test/data/yugen_rpc_decode.json`).
//!
//! [`yugen_object`] is a pure function of the transaction and a [`YugenContext`] that the node
//! fills from its state (the anchor height, a mined bundle's applied mask and statement, the
//! proofs it holds, the coins a deposit spent); an empty context gives the bytes-only reading.

use std::collections::HashMap;

use serde_json::{json, Map, Value};
use zakura_chain::{
    parameters::Network, serialization::ZcashSerialize, transaction::Transaction,
    transparent::Script,
};

use kogany_yugen::yugen_ref::bundle::Bundle;
use kogany_yugen::yugen_ref::transfer::{
    Transfer, FLAG_CANARY_ANY, FLAG_PKG1, FLAG_PKG1_MEMO, FLAG_PKG2, FLAG_PKG2_MEMO,
};

/// What the node knows beyond the transaction's bytes.
#[derive(Clone, Debug, Default)]
pub struct YugenContext {
    /// The activation height and the height anchors resolve at (the block's, or the next
    /// block's for a pooled transaction); `None` for the bytes-only reading.
    pub anchors: Option<(u32, u32)>,
    /// A bundle on the best chain: its applied mask (§15.6).
    pub mask: Option<Vec<bool>>,
    /// A bundle on the best chain: its statement, hex.
    pub statement: Option<String>,
    /// A bundle's two proofs' sizes, when the node holds them.
    pub proofs: Option<(usize, usize)>,
    /// The coins a bundled deposit spent, by (txid in internal order, index): address and value.
    pub coins: HashMap<([u8; 32], u32), (Option<String>, u64)>,
}

fn kind(t: &Transfer) -> &'static str {
    if t.flags() & FLAG_CANARY_ANY != 0 {
        "canary"
    } else if t.value_balance < 0 {
        "deposit"
    } else if t.value_balance > 0 {
        "withdrawal"
    } else {
        "transfer"
    }
}

/// One transfer's own fields (§7.1), as ycashd's `PushYugenTransfer`.
fn push_transfer(o: &mut Map<String, Value>, t: &Transfer, ctx: &YugenContext) {
    let fee = t.fee();
    let fee_i = i64::try_from(fee).unwrap_or(i64::MAX);
    o.insert("fee_class".into(), json!(t.fee_class));
    o.insert("fee_zat".into(), json!(fee));
    o.insert("value_balance_zat".into(), json!(t.value_balance));
    let amount = if t.value_balance < 0 {
        json!(t.value_balance.saturating_neg().saturating_sub(fee_i))
    } else if t.value_balance > 0 {
        json!(t.value_balance)
    } else {
        Value::Null
    };
    o.insert("amount_zat".into(), amount);
    // Scheme 0x01, Falcon-512 (yugen-spec §5.1), the only one enabled: SCHEME2 is reserved and no
    // valid transfer sets it.
    o.insert("scheme".into(), json!("FN-DSA-512"));
    o.insert(
        "nullifiers".into(),
        json!([hex::encode(t.nf[0]), hex::encode(t.nf[1])]),
    );
    o.insert("anchor_slot".into(), json!(t.anchor_slot));
    let anchor = ctx
        .anchors
        .and_then(|(act, at)| kogany_yugen::envelope::resolve_anchor(t.anchor_slot, at, act));
    o.insert("anchor_height".into(), json!(anchor));
    let flags = t.flags();
    let (mut packages, mut memos) = (0, 0);
    for (pkg, memo) in [(FLAG_PKG1, FLAG_PKG1_MEMO), (FLAG_PKG2, FLAG_PKG2_MEMO)] {
        if flags & pkg != 0 {
            packages += 1;
            if flags & memo != 0 {
                memos += 1;
            }
        }
    }
    o.insert("packages".into(), json!(packages));
    o.insert("memos".into(), json!(memos));
}

fn invalid(why: &str, field_bytes: usize) -> Value {
    json!({ "kind": "invalid", "reason": why, "field_bytes": field_bytes })
}

/// The `yugen` object of `tx`; `None` for a transaction that is not Yugen.
pub fn yugen_object(tx: &Transaction, network: &Network, ctx: &YugenContext) -> Option<Value> {
    let field = tx.yugen()?;
    let b = &field.transfer;
    let tx_bytes = tx.zcash_serialized_size();
    let mut o = Map::new();

    if !field.is_bundle() {
        let t = match Transfer::decode(b) {
            Ok(t) => t,
            Err(e) => return Some(invalid(&format!("{e:?}"), b.len())),
        };
        o.insert("kind".into(), json!(format!("leaf-{}", kind(&t))));
        o.insert("field_bytes".into(), json!(b.len()));
        push_transfer(&mut o, &t, ctx);
        o.insert("proof_a_bytes".into(), json!(field.proof_a.len()));
        o.insert("proof_b_bytes".into(), json!(field.proof_b.len()));
        // A leaf's proofs travel inline.
        o.insert("weight".into(), json!(tx_bytes));
        return Some(Value::Object(o));
    }

    match kogany_yugen::bundle::decode(b) {
        Ok(bundle) => bundle_object(tx, network, &bundle, ctx),
        Err(e) => Some(invalid(&format!("{e:?}"), b.len())),
    }
}

/// The `yugen` object of a bundle transaction `tx` whose field decodes to `bundle` (the RPCs pass
/// the bundle they decoded for the context, so it is decoded once).
pub fn bundle_object(
    tx: &Transaction,
    network: &Network,
    bundle: &Bundle,
    ctx: &YugenContext,
) -> Option<Value> {
    let field = tx.yugen()?;
    let b = &field.transfer;
    let tx_bytes = tx.zcash_serialized_size();
    let n = b.len();
    let po = 2 + 129 * bundle.anchors.len();
    let (Some(payees), Some(ha_start), Some(hb_start)) = (
        b.get(po..po + 2).map(|p| u16::from_le_bytes([p[0], p[1]])),
        n.checked_sub(64),
        n.checked_sub(32),
    ) else {
        return Some(invalid("bundle-encoding", n));
    };
    let mut o = Map::new();
    let mask = ctx
        .mask
        .as_ref()
        .filter(|m| m.len() == bundle.records.len());
    o.insert("kind".into(), json!("bundle"));
    o.insert("field_bytes".into(), json!(b.len()));
    o.insert("statement".into(), json!(mask.and(ctx.statement.clone())));
    o.insert("anchors".into(), json!(bundle.anchors.len()));
    o.insert("payees".into(), json!(payees));
    o.insert("transfers".into(), json!(bundle.records.len()));
    let (mut fee, mut skipped, mut applied_n) = (0u64, 0u64, 0usize);
    let mut records = Vec::new();
    for (k, r) in bundle.records.iter().enumerate() {
        let t = &r.transfer;
        let applied = mask.map(|m| m[k]);
        let mut e = Map::new();
        e.insert("index".into(), json!(k));
        e.insert("kind".into(), json!(kind(t)));
        e.insert("applied".into(), json!(applied));
        push_transfer(&mut e, t, ctx);
        if applied.unwrap_or(true) {
            fee = fee.saturating_add(t.fee());
            applied_n += 1;
        } else {
            skipped = skipped.saturating_add(t.fee());
        }
        let outputs: Vec<Value> = kogany_yugen::bundle::record_vout(r)
            .into_iter()
            .map(|(value, script)| {
                json!({
                    "value_zat": value,
                    "script": hex::encode(&script),
                    "address": super::ycash_script::script_address(&Script::new(&script), network),
                })
            })
            .collect();
        e.insert("outputs".into(), json!(outputs));
        let inputs: Vec<Value> = r
            .vin
            .iter()
            .map(|i| {
                let mut txid = i.prevout.txid;
                let coin = ctx.coins.get(&(txid, i.prevout.index));
                txid.reverse();
                json!({
                    "txid": hex::encode(txid),
                    "vout": i.prevout.index,
                    "scriptsig_bytes": i.script_sig.len(),
                    "address": coin.and_then(|c| c.0.clone()),
                    "value_zat": coin.map(|c| c.1),
                })
            })
            .collect();
        e.insert("inputs".into(), json!(inputs));
        records.push(Value::Object(e));
    }
    o.insert("applied".into(), json!(mask.map(|_| applied_n)));
    o.insert("fee_zat".into(), json!(fee));
    o.insert("skipped_fee_zat".into(), json!(mask.map(|_| skipped)));
    o.insert(
        "proof_hash_a".into(),
        json!(hex::encode(b.get(ha_start..hb_start).unwrap_or_default())),
    );
    o.insert(
        "proof_hash_b".into(),
        json!(hex::encode(b.get(hb_start..).unwrap_or_default())),
    );
    o.insert("proof_a_bytes".into(), json!(ctx.proofs.map(|p| p.0)));
    o.insert("proof_b_bytes".into(), json!(ctx.proofs.map(|p| p.1)));
    // W5's weight of the bundle: its bytes and its two sidecar proofs.
    o.insert(
        "weight".into(),
        json!(ctx.proofs.map(|(a, p)| tx_bytes + a + p)),
    );
    o.insert("records".into(), json!(records));
    Some(Value::Object(o))
}

#[cfg(test)]
mod tests {
    use super::*;
    use zakura_chain::serialization::ZcashDeserialize;

    /// The Yugen branch id the yv vectors sign for.
    const BRANCH_ID: u32 = 1_497_845_296;

    fn cases() -> Vec<Value> {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/yugen/rpc/yugen_rpc_decode.json");
        serde_json::from_str(&std::fs::read_to_string(path).expect("vector file")).expect("json")
    }

    fn context(c: &Value) -> YugenContext {
        let mut ctx = YugenContext::default();
        let Some(x) = c.get("context") else {
            return ctx;
        };
        let n = |v: &Value| u32::try_from(v.as_u64().expect("number")).expect("u32");
        ctx.anchors = Some((n(&x["activation"]), n(&x["at"])));
        ctx.mask = x["mask"]
            .as_array()
            .map(|m| m.iter().map(|b| b.as_bool().expect("bool")).collect());
        ctx.statement = x["statement"].as_str().map(str::to_owned);
        ctx.proofs = x["proofs"].as_array().map(|p| {
            (
                p[0].as_u64().expect("size") as usize,
                p[1].as_u64().expect("size") as usize,
            )
        });
        for coin in x["coins"].as_array().into_iter().flatten() {
            let mut txid: [u8; 32] = hex::decode(coin["txid"].as_str().expect("txid"))
                .expect("hex")
                .try_into()
                .expect("32 bytes");
            txid.reverse();
            ctx.coins.insert(
                (txid, n(&coin["vout"])),
                (
                    coin["address"].as_str().map(str::to_owned),
                    coin["value_zat"].as_u64().expect("value"),
                ),
            );
        }
        ctx
    }

    /// The shared vector (ycash6 `src/test/data/yugen_rpc_decode.json`, byte-identical): each
    /// transaction's object from its bytes and, where a case has one, a context (a mined bundle with
    /// a partial applied mask, its statement, proofs and a deposited coin; a mined leaf), as
    /// ycashd's `YugenTxToJSONCore` writes it and as the explorer's decoder reads it. An invalid
    /// field's `reason` is each node's own text, so only its kind and size are compared.
    #[test]
    fn yugen_rpc_decode_vector() {
        let cases = cases();
        assert!(cases.len() >= 9);
        let network = Network::new_regtest(Default::default());
        for case in cases {
            let name = case["name"].as_str().expect("name");
            assert_eq!(case["network"], "regtest");
            let bytes = hex::decode(case["hex"].as_str().expect("hex")).expect("hex");
            let tx = Transaction::zcash_deserialize(&*bytes).expect("transaction");
            let got = yugen_object(&tx, &network, &context(&case)).expect("a Yugen transaction");
            if case["yugen"]["kind"] == "invalid" {
                assert_eq!(got["kind"], "invalid", "{name}");
                assert_eq!(got["field_bytes"], case["yugen"]["field_bytes"], "{name}");
                continue;
            }
            assert_eq!(got, case["yugen"], "{name}");
        }
    }

    /// The mined bundle's statement in the vector is the one this node computes for it at the
    /// context's height (bundle_views, mode 0, as yugen_getblockdata): the mask does not enter it.
    #[test]
    fn yugen_rpc_vector_statement() {
        let case = cases()
            .into_iter()
            .find(|c| c["name"] == "bundle-records-mined-partial")
            .expect("case");
        let bytes = hex::decode(case["hex"].as_str().expect("hex")).expect("hex");
        let tx = Transaction::zcash_deserialize(&*bytes).expect("transaction");
        let bundle =
            kogany_yugen::bundle::decode(&tx.yugen().expect("yugen").transfer).expect("bundle");
        let x = &case["context"];
        let (_, stmt) = kogany_yugen::verify::bundle::bundle_views(
            &bundle,
            BRANCH_ID,
            2,
            x["at"].as_u64().expect("at") as u32,
            x["activation"].as_u64().expect("act") as u32,
            0,
        )
        .expect("views");
        assert_eq!(
            hex::encode(stmt),
            x["statement"].as_str().expect("statement")
        );
    }
}

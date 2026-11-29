//! kogany (Yugen M5, Y11): `valuePools` with ycash6's `yugen` entry.

use serde::de::value::Error as DeError;
use serde_json::{json, Value};
use zakura_chain::value_balance::ValueBalance;

use super::super::*;

fn six() -> BlockchainValuePoolBalances {
    GetBlockchainInfoBalance::value_pools(ValueBalance::zero(), None).into()
}

#[test]
fn six_pools_serialize_unchanged() {
    let v = serde_json::to_value(six()).unwrap();
    let ids: Vec<_> = v
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        ids,
        [
            "transparent",
            "sprout",
            "sapling",
            "orchard",
            "lockbox",
            "ironwood"
        ]
    );
}

#[test]
fn yugen_entry_is_at_ycash6_index_in_ycash6_shape() {
    let pools = six().with_yugen(Some(YugenValuePool::from_balances(
        100_000_000,
        250_000_000,
        true,
    )));
    let v = serde_json::to_value(&pools).unwrap();
    let arr = v.as_array().unwrap();
    assert_eq!(arr.len(), 7);
    // ycash6's order (src/rpc/blockchain.cpp: transparent, sprout, sapling, orchard, yugen), then
    // kogany's Lockbox and Ironwood: a client reading by position sees ycash6's indexes 0-4.
    let ids: Vec<_> = arr.iter().map(|e| e["id"].as_str().unwrap()).collect();
    assert_eq!(
        ids,
        [
            "transparent",
            "sprout",
            "sapling",
            "orchard",
            "yugen",
            "lockbox",
            "ironwood"
        ]
    );
    assert_eq!(BlockchainValuePoolBalances::YUGEN_INDEX, 4);
    // ycash6 `ValuePoolDesc`: id, monitored, chainValue, chainValueZat, valueDelta, valueDeltaZat.
    let text = serde_json::to_string(&arr[4]).unwrap();
    assert_eq!(
        text,
        r#"{"id":"yugen","monitored":true,"chainValue":2.5,"chainValueZat":250000000,"valueDelta":1.5,"valueDeltaZat":150000000}"#
    );
    // getblockchaininfo writes no delta.
    let tip = YugenValuePool::from_balances(100_000_000, 250_000_000, false);
    assert_eq!(
        serde_json::to_value(&tip).unwrap(),
        json!({"id": "yugen", "monitored": true, "chainValue": 2.5, "chainValueZat": 250_000_000})
    );
}

#[test]
fn unknown_yugen_entry_has_no_value() {
    assert_eq!(
        serde_json::to_value(YugenValuePool::unknown()).unwrap(),
        json!({"id": "yugen", "monitored": false})
    );
    // Out-of-range balances are never shown as a value.
    assert_eq!(
        YugenValuePool::from_balances(0, -1, true),
        YugenValuePool::unknown()
    );
}

#[test]
fn deserializes_kogany_and_ycash6_orders() {
    let pools = six().with_yugen(Some(YugenValuePool::from_balances(0, 7, true)));
    let kogany: Vec<Value> = serde_json::from_value(serde_json::to_value(&pools).unwrap()).unwrap();
    let back = blockchain_value_pool_balances_from_vec::<DeError>(kogany.clone()).unwrap();
    assert_eq!(back, pools);

    // The yugen entry last (the earlier kogany order) still reads.
    let mut last = kogany.clone();
    let entry = last.remove(4);
    last.push(entry);
    let back = blockchain_value_pool_balances_from_vec::<DeError>(last.clone()).unwrap();
    assert_eq!(back, pools);
    assert_eq!(back[5].id(), "ironwood");

    // Without a Yugen entry, the six pools compare equal to the plain array.
    let plain = blockchain_value_pool_balances_from_vec::<DeError>(last[..6].to_vec()).unwrap();
    assert!(plain == GetBlockchainInfoBalance::value_pools(ValueBalance::zero(), None));
}

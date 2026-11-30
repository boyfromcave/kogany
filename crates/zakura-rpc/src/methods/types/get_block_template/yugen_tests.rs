//! kogany (Yugen M5, package Y10): the template's Yugen half (ycash6 `src/miner.cpp:578-592`,
//! `TemplateRecordRun`, `src/rpc/mining.cpp:760-768, 858-859, 1139-1207` at `upgrade/yugen`).

use std::{collections::HashMap, sync::Arc};

use zakura_chain::{
    amount::{Amount, NonNegative},
    block::Height,
    parameters::{
        testnet::{ConfiguredActivationHeights, RegtestParameters},
        Network,
    },
    serialization::ZcashDeserializeInto,
    transaction::{Transaction, UnminedTx, VerifiedUnminedTx},
};
use zcash_address::{ToAddress, ZcashAddress};
use zcash_protocol::consensus::NetworkType;

use super::{
    coinbase_for::CoinbaseAmounts,
    ycash::{TemplateFilter, YugenFilter, YugenFilterState},
    MinerParams,
};
use crate::{config::mining, methods::types::transaction::TransactionTemplate};

const ACTIVATION: u32 = 32;
/// The pool cap of every network.
const CAP: i64 = 100_000_000_000_000;

fn network() -> Network {
    Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
        vault: Some(16),
        yugen: Some(ACTIVATION),
        overwinter: Some(1),
        sapling: Some(1),
        blossom: Some(1),
        heartwood: Some(1),
        canopy: Some(1),
        ..Default::default()
    }))
}

fn amount(zat: i64) -> Amount<NonNegative> {
    Amount::try_from(zat).expect("a valid amount")
}

/// A YV transaction (`testdata/yugen/yv/transactions.json`, unmodified).
fn yv(name: &str) -> VerifiedUnminedTx {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/yugen/yv/transactions.json");
    let doc: serde_json::Value =
        serde_json::from_slice(&std::fs::read(path).expect("read")).expect("JSON");
    let v = doc["transactions"]
        .as_array()
        .expect("transactions")
        .iter()
        .find(|v| v["name"] == name)
        .expect("the vector exists");
    let tx: Transaction = hex::decode(v["encoding"].as_str().expect("hex"))
        .expect("hex")
        .zcash_deserialize_into()
        .expect("the vector deserializes");
    assert!(tx.is_yugen());
    VerifiedUnminedTx::new(
        UnminedTx::from(tx),
        amount(100_000),
        0,
        0,
        Arc::new(Vec::new()),
    )
    .expect("the test transaction pays the relay fee")
}

fn filter(state: Option<YugenFilterState>) -> TemplateFilter {
    TemplateFilter::new(Height(40), None, None).with_yugen(Some(YugenFilter::new(CAP, state)))
}

fn state(balance: i64, debits: &[(&VerifiedUnminedTx, i64)]) -> YugenFilterState {
    YugenFilterState {
        balance,
        stale: Default::default(),
        debits: debits
            .iter()
            .map(|(tx, d)| (tx.transaction.id().mined_id(), *d))
            .collect::<HashMap<_, _>>(),
    }
}

#[test]
fn the_template_filter_follows_ycashd() {
    let _init_guard = zakura_test::init();
    let leaf = yv("leaf-plain");
    let other = yv("leaf-withdrawal");
    let bundle = yv("bundle-plain");

    // No pool state: every Yugen candidate is left out (fail closed).
    assert!(!filter(None).keep(&leaf));

    // Stale at the template's height.
    let mut stale = state(1_000_000, &[(&leaf, 10)]);
    stale.stale.insert(leaf.transaction.id().mined_id());
    assert!(!filter(Some(stale)).keep(&leaf));

    // The turnstile, in template order: B - running debit - debit stays in [0, MAX_MONEY].
    let mut f = filter(Some(state(1_000, &[(&leaf, 600), (&other, 600)])));
    assert!(f.keep(&leaf), "1,000 - 600 is in range");
    assert!(!f.keep(&other), "1,000 - 600 - 600 is not");
    let mut f = filter(Some(state(1_000, &[(&leaf, 1_001)])));
    assert!(!f.keep(&leaf));

    // A leaf deposit may not take B above cap(h).
    let cap = CAP;
    assert!(!filter(Some(state(cap, &[(&leaf, -1)]))).keep(&leaf));
    assert!(filter(Some(state(cap - 1, &[(&leaf, -1)]))).keep(&leaf));

    // A bundle whose proofs the mempool does not hold has no sidecar entry: left out.
    assert!(!filter(Some(state(1_000_000, &[(&bundle, 0)]))).keep(&bundle));
}

fn transparent_miner(net: &Network) -> MinerParams {
    MinerParams::new(
        net,
        mining::Config {
            miner_address: Some(ZcashAddress::from_transparent_p2pkh(
                NetworkType::Regtest,
                [0x7e; 20],
            )),
            ..Default::default()
        },
    )
    .expect("the test miner address is valid")
}

fn outputs(
    coinbase: &TransactionTemplate<zakura_chain::amount::NegativeOrZero>,
) -> Vec<(i64, Vec<u8>)> {
    let tx: Transaction = coinbase
        .data
        .as_ref()
        .zcash_deserialize_into()
        .expect("the coinbase deserializes");
    tx.outputs()
        .iter()
        .map(|o| (i64::from(o.value), o.lock_script.as_raw_bytes().to_vec()))
        .collect()
}

#[test]
fn the_record_run_is_the_coinbase_tail_paid_out_of_the_reward() {
    let _init_guard = zakura_test::init();
    let net = network();
    let params = transparent_miner(&net);
    let height = Height(40);
    let fees = amount(10_000);
    let mut p2pkh = vec![0x76, 0xa9, 0x14];
    p2pkh.extend_from_slice(&[0x11; 20]);
    p2pkh.extend_from_slice(&[0x88, 0xac]);
    // A script the transparent builder has no address for (a post-quantum owner's, say).
    let other = vec![0x51];
    let run = vec![(p2pkh.clone(), 3_000u64), (other.clone(), 2_000u64)];

    let plain =
        TransactionTemplate::new_coinbase(&net, height, &params, fees, None).expect("builds");
    let with_run =
        TransactionTemplate::new_coinbase_with_yugen_run(&net, height, &params, fees, None, &run)
            .expect("builds");
    let (plain, with_run) = (outputs(&plain), outputs(&with_run));
    assert_eq!(with_run.len(), plain.len() + 2);
    assert_eq!(with_run[0].0, plain[0].0 - 5_000, "the miner pays the run");
    assert_eq!(with_run[0].1, plain[0].1);
    let tail: Vec<_> = with_run[with_run.len() - 2..].to_vec();
    assert_eq!(tail, vec![(3_000, p2pkh), (2_000, other)]);
    assert_eq!(
        with_run.iter().map(|o| o.0).sum::<i64>(),
        plain.iter().map(|o| o.0).sum::<i64>()
    );
}

/// ycash6 `getcoinbasetemplatefor` (`b5/free-movement`): `amount = subsidy - fund + fees -
/// yugenrun - yugenwithheld`; the record run is not the fund.
#[test]
fn getcoinbasetemplatefor_reports_the_run_and_the_withheld_fees_as_ycashd() {
    let _init_guard = zakura_test::init();
    let net = network();
    let height = Height(40);
    let base = CoinbaseAmounts::derive(&net, height, amount(10_000), 0).expect("derives");
    let run = vec![(vec![0x51], 2_000u64)];
    let amounts = base.clone().with_yugen_run(run.clone(), 300).expect("fits");
    assert_eq!(i64::from(amounts.amount), i64::from(base.amount) - 2_300);
    assert_eq!(amounts.run_total(), 2_000);
    assert_eq!(i64::from(amounts.withheld), 300);
    // The fund and its rule are the height's, with or without a run.
    assert_eq!(amounts.fund_value(), base.fund_value());
    assert_eq!(amounts.fund_rule, base.fund_rule);
    assert_eq!(amounts.run, run);
    // Without a run and withheld fees nothing changes.
    let same = base.clone().with_yugen_run(Vec::new(), 0).expect("fits");
    assert_eq!(same, base);
    // More withheld than the address would receive is refused.
    assert!(base.clone().with_yugen_run(Vec::new(), u64::MAX).is_err());
}

#[test]
fn a_bundle_template_entry_carries_its_proofs_and_weight() {
    let _init_guard = zakura_test::init();
    let bundle = yv("bundle-plain");
    let mut entry: TransactionTemplate<NonNegative> = (&bundle).into();
    let json = serde_json::to_value(&entry).expect("serializes");
    assert!(json.get("proofs").is_none() && json.get("weight").is_none());
    entry.yugen_bundle = Some(crate::methods::types::transaction::YugenBundleTemplate {
        proofs: vec!["00".into(), "0102".into()],
        weight: 1_234,
    });
    let json = serde_json::to_value(&entry).expect("serializes");
    assert_eq!(json["proofs"], serde_json::json!(["00", "0102"]));
    assert_eq!(json["weight"], 1_234);
    let back: TransactionTemplate<NonNegative> =
        serde_json::from_value(json).expect("deserializes");
    assert_eq!(back.yugen_bundle, entry.yugen_bundle);
}

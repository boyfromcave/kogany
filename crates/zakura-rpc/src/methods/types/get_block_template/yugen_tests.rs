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
    transaction::{LockTime, Transaction, UnminedTx, VerifiedUnminedTx},
    transparent,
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

    // A leaf deposit (`value_balance < 0`) may not take B above cap(h).
    let cap = CAP;
    let deposit = yv("leaf-deposit");
    assert!(!filter(Some(state(cap, &[(&deposit, -1)]))).keep(&deposit));
    assert!(filter(Some(state(cap - 1, &[(&deposit, -1)]))).keep(&deposit));

    // A bundle whose proofs the mempool does not hold has no sidecar entry: left out.
    assert!(!filter(Some(state(1_000_000, &[(&bundle, 0)]))).keep(&bundle));
}

fn transparent_miner(net: &Network) -> MinerParams {
    MinerParams::new(
        net,
        mining::Config {
            miner_address: Some(
                ZcashAddress::from_transparent_p2pkh(NetworkType::Regtest, [0x7e; 20]).into(),
            ),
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

/// A YV transaction without its Yugen field: a candidate that is not Yugen's.
fn not_yugen(name: &str) -> VerifiedUnminedTx {
    let mut tx = (**yv(name).transaction.transaction()).clone();
    if let Transaction::V4 { yugen, .. } = &mut tx {
        *yugen = None;
    }
    assert!(!tx.is_yugen());
    VerifiedUnminedTx::new(
        UnminedTx::from(tx),
        amount(100_000),
        0,
        0,
        Arc::new(Vec::new()),
    )
    .expect("the test transaction pays the relay fee")
}

fn size(tx: &VerifiedUnminedTx) -> u64 {
    u64::try_from(tx.transaction.size()).expect("fits")
}

/// ycash6 `TestForBlock` at `b5/free-movement` (addendum A-5, review H-2): a selected bundle
/// reserves the bytes its payee table may add to the coinbase's record run, and the reserve
/// counts against the block size for every candidate after it; once the template holds
/// sidecar proofs, a candidate that is not Yugen's is weighed against W3 too.
#[test]
fn the_template_filter_reserves_the_record_run_and_weighs_every_candidate() {
    let _init_guard = zakura_test::init();
    // The YV bundle with one record claimed by a P2PKH script: a payee table of one entry.
    let bundle = {
        use kogany_yugen::yugen_ref::bundle::Node;
        let mut tx = (**yv("bundle-records").transaction.transaction()).clone();
        if let Transaction::V4 {
            yugen: Some(field), ..
        } = &mut tx
        {
            let mut b = kogany_yugen::bundle::decode(&field.transfer).expect("decodes");
            let (Node::Sub { recs, .. } | Node::Merge { recs, .. }) = &mut b.tree;
            let mut p2pkh = vec![0x76, 0xa9, 0x14];
            p2pkh.extend_from_slice(&[0x11; 20]);
            p2pkh.extend_from_slice(&[0x88, 0xac]);
            recs[0] = p2pkh;
            field.transfer = b.encode();
        }
        VerifiedUnminedTx::new(
            UnminedTx::from(tx),
            amount(100_000),
            0,
            0,
            Arc::new(Vec::new()),
        )
        .expect("the test transaction pays the relay fee")
    };
    let plain = not_yugen("leaf-withdrawal");
    let field = bundle.transaction.transaction().yugen().expect("Yugen");
    let run = kogany_yugen::bundle::run_bytes_max(
        &kogany_yugen::bundle::decode(&field.transfer).expect("decodes"),
    );
    assert_eq!(
        run,
        2 + 8 + 1 + 25,
        "one payee, a P2PKH script, as serialized"
    );
    let put_proofs = |each: usize| {
        zakura_consensus::transaction::yugen_mempool::put_proofs(
            bundle.transaction.id().mined_id(),
            vec![vec![0; each], vec![0; each]],
        )
    };
    put_proofs(1);
    let with = |reserved: u64| {
        let mut f = filter(Some(state(1_000_000, &[(&bundle, 0)])));
        f.reserve(reserved, 0);
        f
    };

    // Without a bundle the Yugen half asks nothing of a candidate that is not Yugen's.
    assert!(with(1_990_000).keep(&plain));

    // W2: block bytes and the reserve stay below the block size limit less 1,000, for the
    // bundle itself and for the candidate after it.
    let limit = zakura_chain::block::MAX_BLOCK_BYTES - 1000;
    let room = limit - size(&bundle) - run;
    assert!(
        !with(room).keep(&bundle),
        "the bundle's own run fills the block"
    );
    let after = room - size(&plain);
    let mut f = with(after);
    assert!(f.keep(&bundle));
    assert!(!f.keep(&plain), "the reserve leaves no room");
    let mut f = with(after - 1);
    assert!(f.keep(&bundle));
    assert!(f.keep(&plain));

    // Sigops: the run's legacy sigops (1 for the P2PKH payee) are reserved against the
    // block's 20,000 for the bundle and for every candidate after it.
    let limit = zakura_consensus::MAX_BLOCK_SIGOPS;
    let with_sigops = |sigops: u32| {
        let mut f = filter(Some(state(1_000_000, &[(&bundle, 0)])));
        f.reserve(1000, sigops);
        f
    };
    let counting = VerifiedUnminedTx::new(
        plain.transaction.clone(),
        amount(100_000),
        1,
        0,
        Arc::new(Vec::new()),
    )
    .expect("the test transaction pays the relay fee");
    assert!(with_sigops(limit).keep(&counting), "no bundle, no reserve");
    // ycashd leaves a candidate out when the sigops with the run's reach the limit (`>=`).
    assert!(!with_sigops(limit - 1).keep(&bundle), "no room for the run");
    let mut f = with_sigops(limit - 2);
    assert!(f.keep(&bundle));
    assert!(f.keep(&plain), "a candidate without sigops fits");
    assert!(!f.keep(&counting), "the run's sigop is reserved");
    let mut f = with_sigops(limit - 3);
    assert!(f.keep(&bundle));
    assert!(f.keep(&counting));

    // W5's byte bound: the bundles' bytes and the run within 2,000,000 less the leaf
    // reserve, counted over the bundles kept.
    let byte_room =
        kogany_yugen::params::BLOCK_BYTES_MAX - kogany_yugen::params::LEAF_BYTES_RESERVE as u64;
    // (The filter does not ask whether a candidate is new: the same bundle is counted again.)
    let each = size(&bundle) + run;
    let fit = byte_room / each;
    assert!(
        1000 + (fit + 1) * each < zakura_chain::block::MAX_BLOCK_BYTES - 1000,
        "W5's byte bound is met before the block size limit"
    );
    let mut f = filter(Some(state(1_000_000, &[(&bundle, 0)])));
    for kept in 0..fit {
        assert!(f.keep(&bundle), "bundle {kept} is within W5's byte bound");
    }
    assert!(!f.keep(&bundle), "over W5's byte bound");

    // W3: block bytes, the sidecar, the reserve and 50,000 bytes stay within 4,000,000 for a
    // candidate that is not Yugen's.
    let proof_bytes = 2_000_000u64;
    put_proofs(1_000_000);
    let w3 = kogany_yugen::params::BLOCK_WEIGHT_MAX;
    let fits = w3 - 50_000 - proof_bytes - run - size(&bundle) - size(&plain);
    let mut f = with(fits);
    assert!(f.keep(&bundle));
    assert!(f.keep(&plain));
    let mut f = with(fits + 1);
    assert!(f.keep(&bundle));
    assert!(!f.keep(&plain), "over W3 with the sidecar");
}

/// ycash6 `CreateNewBlock` at `b5/free-movement` (addendum A-5): a bundle's fee in the template
/// is that of its applied transfers, and the coinbase's fee is minus the sum of the template's
/// fees so computed.
#[test]
fn a_bundle_template_fee_leaves_out_its_skipped_transfers_fees() {
    use zakura_chain::{
        serialization::DateTime32,
        value_balance::ValueBalance,
        work::difficulty::{CompactDifficulty, ExpandedDifficulty, U256},
    };
    let _init_guard = zakura_test::init();
    let net = network();
    let params = transparent_miner(&net);
    let (bundle, leaf) = (yv("bundle-plain"), yv("leaf-plain"));
    let txid = bundle.transaction.id().mined_id();
    let chain_info = zakura_state::GetBlockTemplateChainInfo {
        value_pools: ValueBalance::zero(),
        expected_difficulty: CompactDifficulty::from(ExpandedDifficulty::from(U256::one())),
        tip_height: Height(39),
        tip_hash: zakura_chain::block::Hash([1; 32]),
        cur_time: DateTime32::from(1_654_008_617),
        min_time: DateTime32::from(1_654_008_606),
        max_time: DateTime32::from(1_654_008_728),
        chain_history_root: Some(zakura_chain::block::CHAIN_HISTORY_ACTIVATION_RESERVED.into()),
    };
    let template = |withheld: &[(zakura_chain::transaction::Hash, u64)]| {
        super::BlockTemplateResponse::new_internal_with_yugen_run(
            &net,
            None,
            &params,
            &chain_info,
            "0".repeat(46).parse().expect("a long poll id"),
            vec![(0, bundle.clone()), (0, leaf.clone())],
            None,
            &[],
            withheld,
        )
    };
    let fee_of = |t: &super::BlockTemplateResponse, id| {
        let entry = t.transactions.iter().find(|e| e.hash == id);
        i64::from(entry.expect("in the template").fee)
    };
    let all = template(&[]).expect("builds");
    assert_eq!(fee_of(&all, txid), 100_000);
    assert_eq!(i64::from(all.coinbase_txn.fee), -200_000);

    let less = template(&[(txid, 40_000)]).expect("builds");
    assert_eq!(fee_of(&less, txid), 60_000);
    assert_eq!(fee_of(&less, leaf.transaction.id().mined_id()), 100_000);
    assert_eq!(i64::from(less.coinbase_txn.fee), -160_000);
    let paid = |t: &super::BlockTemplateResponse| -> i64 {
        outputs(&t.coinbase_txn).iter().map(|o| o.0).sum()
    };
    assert_eq!(paid(&less), paid(&all) - 40_000);

    // More withheld than the bundle's fee is refused.
    assert!(template(&[(txid, 100_001)]).is_err());
}

/// The PQ coinbase rule (pqready plan PQ-D11, template policy over the consensus rule): the
/// record run pays a bundle's payees from the coinbase. From step 2 a coinbase pays value only
/// to post-quantum scripts: a bundle whose payee table names a legacy script is left out of a
/// step 2 template, one whose payees are all post-quantum is kept, and below step 2 both are.
/// From step 1 a coinbase pays no post-quantum script of an inactive scheme: a bundle that
/// names an FN-DSA-512 payee is left out where Falcon is not active, and kept below step 1.
#[test]
fn a_template_leaves_out_a_bundle_the_pq_coinbase_rule_cannot_pay() {
    let _init_guard = zakura_test::init();
    let mut p2pkh = vec![0x76, 0xa9, 0x14];
    p2pkh.extend_from_slice(&[0x12; 20]);
    p2pkh.extend_from_slice(&[0x88, 0xac]);
    let mut pqpkh = vec![0x20];
    pqpkh.extend_from_slice(&[0x13; 32]);
    pqpkh.extend_from_slice(&[0x51, 0xc2]);

    // The YV bundle with one record, claimed by `payee`.
    let bundle_paying = |payee: &[u8]| {
        use kogany_yugen::yugen_ref::bundle::Node;
        let mut tx = (**yv("bundle-records").transaction.transaction()).clone();
        if let Transaction::V4 {
            yugen: Some(field), ..
        } = &mut tx
        {
            let mut b = kogany_yugen::bundle::decode(&field.transfer).expect("decodes");
            let (Node::Sub { recs, .. } | Node::Merge { recs, .. }) = &mut b.tree;
            for rec in recs.iter_mut() {
                *rec = payee.to_vec();
            }
            field.transfer = b.encode();
        }
        let bundle = VerifiedUnminedTx::new(
            UnminedTx::from(tx),
            amount(100_000),
            0,
            0,
            Arc::new(Vec::new()),
        )
        .expect("the test transaction pays the relay fee");
        zakura_consensus::transaction::yugen_mempool::put_proofs(
            bundle.transaction.id().mined_id(),
            vec![vec![0; 1], vec![0; 1]],
        );
        bundle
    };
    // PQREADY at 8, step 1 at 20, step 2 at 40, no Falcon height (Regtest's default).
    let network = Network::new_regtest(RegtestParameters {
        activation_heights: ConfiguredActivationHeights {
            pqready: Some(8),
            pq_coinbase_step1: Some(20),
            pq_coinbase_step2: Some(40),
            overwinter: Some(1),
            sapling: Some(1),
            blossom: Some(1),
            heartwood: Some(1),
            canopy: Some(1),
            ..Default::default()
        },
        ..Default::default()
    });
    let keep = |bundle: &VerifiedUnminedTx, height: u32| {
        TemplateFilter::new(Height(height), None, None)
            .with_yugen(Some(
                YugenFilter::new(CAP, Some(state(1_000_000, &[(bundle, 0)])))
                    .with_pq_coinbase(&network, Height(height)),
            ))
            .keep(bundle)
    };

    let legacy = bundle_paying(&p2pkh);
    let post_quantum = bundle_paying(&pqpkh);
    let mut falcon_script = pqpkh.clone();
    falcon_script[33] = 0x52;
    let falcon = bundle_paying(&falcon_script);
    for height in [19, 20, 39] {
        assert!(keep(&legacy, height), "below step 2 a legacy payee is paid");
        assert!(keep(&post_quantum, height));
    }
    assert!(!keep(&legacy, 40), "no step 2 coinbase can pay it");
    assert!(keep(&post_quantum, 40));
    // An inactive scheme: paid below step 1 (the coinbase is not examined there), left out
    // from it.
    assert!(keep(&falcon, 19));
    for height in [20, 39, 40] {
        assert!(!keep(&falcon, height), "no coinbase at {height} can pay it");
    }
}

/// The Yugen size and sigop tests of a template start from what the header and the coinbase take:
/// a bundle whose own and record run's sigops fill what the coinbase leaves is left out, and so is
/// one of a bundle and a payment whose bytes do.
#[test]
fn sync_guard_yugen_the_filter_starts_from_the_coinbase() {
    use super::zip317::select_mempool_transactions_filtered;
    use zakura_node_services::mempool::TransactionDependencies;

    let _init_guard = zakura_test::init();
    let network = network();
    let height = Height(40);
    let miner = transparent_miner(&network);
    let coinbase = TransactionTemplate::new_coinbase(&network, height, &miner, amount(0), None)
        .expect("a coinbase");
    assert!(coinbase.sigops > 0, "the coinbase pays a P2PKH address");

    let mut p2pkh = vec![0x76, 0xa9, 0x14];
    p2pkh.extend_from_slice(&[0x12; 20]);
    p2pkh.extend_from_slice(&[0x88, 0xac]);
    let mut tx = (**yv("bundle-records").transaction.transaction()).clone();
    let Transaction::V4 {
        yugen: Some(field), ..
    } = &mut tx
    else {
        panic!("a Yugen transaction");
    };
    let mut bundle = kogany_yugen::bundle::decode(&field.transfer).expect("decodes");
    let (kogany_yugen::yugen_ref::bundle::Node::Sub { recs, .. }
    | kogany_yugen::yugen_ref::bundle::Node::Merge { recs, .. }) = &mut bundle.tree;
    for rec in recs.iter_mut() {
        *rec = p2pkh.clone();
    }
    let payees = u32::try_from(bundle.tree.payees().len()).expect("small");
    let run = kogany_yugen::bundle::run_bytes_max(&bundle);
    assert!(payees > 0);
    field.transfer = bundle.encode();
    let tx = UnminedTx::from(tx);
    zakura_consensus::transaction::yugen_mempool::put_proofs(
        tx.id().mined_id(),
        vec![vec![0; 1], vec![0; 1]],
    );

    // ycashd leaves the candidate out when the sum reaches the limit.
    let full = zakura_consensus::MAX_BLOCK_SIGOPS - coinbase.sigops - payees;
    for (sigops, selected) in [(full - 1, 1), (full, 0)] {
        let tx = VerifiedUnminedTx::new(tx.clone(), amount(100_000), sigops, 0, Arc::default())
            .expect("the relay fee is paid");
        let filter = filter(Some(state(1_000_000, &[(&tx, 0)])));
        let template = select_mempool_transactions_filtered(
            &network,
            height,
            &miner,
            None,
            vec![tx],
            TransactionDependencies::default(),
            Some(filter),
        )
        .expect("a template");
        assert_eq!(template.len(), selected, "{sigops} sigops");
    }

    // The coinbase of a Sapling miner is larger than the 1,000 bytes ycashd reserves.
    let sapling = "yregtestsapling1xl84ekz6stprmvrp39s77mf9t953nqjndwlcjtzfrr3cgjjez87639xm4u9pfuvylrhec7x0pw7";
    let miner = MinerParams::new(
        &network,
        mining::Config {
            miner_address: Some(sapling.parse().expect("an address")),
            ..Default::default()
        },
    )
    .expect("a miner");
    let coinbase = TransactionTemplate::coinbase_resource_usage(&network, height, &miner, None)
        .expect("a coinbase");
    // A regtest header and the transaction count take 180 bytes.
    let reserved = 180 + coinbase.max_serialized_size as u64;
    assert!(reserved > 1_000);
    let bundle = VerifiedUnminedTx::new(tx, amount(100_000), 0, 0, Arc::default())
        .expect("the relay fee is paid");
    let payment = |size: u64| {
        let transaction = |padding: usize| {
            UnminedTx::from(Transaction::V4 {
                inputs: vec![],
                outputs: vec![transparent::Output {
                    value: amount(1),
                    lock_script: transparent::Script::new(&vec![0x51; padding]),
                }],
                lock_time: LockTime::unlocked(),
                expiry_height: Height(0),
                joinsplit_data: None,
                sapling_shielded_data: None,
                yugen: None,
            })
        };
        // The script's length takes five bytes at both sizes.
        let size = usize::try_from(size).expect("small");
        let transaction = transaction(100_000 + size - transaction(100_000).size());
        assert_eq!(transaction.size(), size);
        VerifiedUnminedTx::new(transaction, amount(1_000_000_000), 0, 0, Arc::default())
            .expect("the relay fee is paid")
    };
    let full = zakura_chain::block::MAX_BLOCK_BYTES
        - 1_000
        - reserved
        - run
        - bundle.transaction.size() as u64;
    for (size, selected) in [(full - 1, 2), (full, 1)] {
        let template = select_mempool_transactions_filtered(
            &network,
            height,
            &miner,
            None,
            vec![bundle.clone(), payment(size)],
            TransactionDependencies::default(),
            Some(filter(Some(state(1_000_000, &[(&bundle, 0)])))),
        )
        .expect("a template");
        assert_eq!(template.len(), selected, "a payment of {size} bytes");
    }
}

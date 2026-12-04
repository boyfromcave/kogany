//! Prover pay (spec 0.6.0 §13.3.3, §13.3.12, SPEC-230): what consensus pays the provers.
//!
//! The record run (the claimed records' pays, scripts in first-paid order, summed) must be the
//! coinbase's last outputs; within a bundle it is at most `POT_b = floor(600 * F_b / 1000)` of the
//! applied fees, and the includer keeps the rest. Tests only; the same cases as ycash6's gtest
//! `Yugen.BundleProverPayRunInCoinbase` (pays 7, 3, 2 to scripts `51`, `52`, `51`).

use kogany_yugen::{bundle, yugen_ref};

fn vectors(name: &str) -> Vec<serde_json::Value> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/yugen");
    let text = std::fs::read_to_string(root.join(name)).expect("vector file");
    let v: serde_json::Value = serde_json::from_str(&text).expect("json");
    v["vectors"].as_array().expect("vectors array").clone()
}

fn bytes(v: &serde_json::Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex")).expect("hex")
}

const S1: &[u8] = &[0x51];
const S2: &[u8] = &[0x52];

fn run() -> Vec<(Vec<u8>, u64)> {
    bundle::record_run([(S1, 7), (S2, 3), (S1, 2), (S2, 0)]).expect("run")
}

fn check(tail: &[(i64, &[u8])]) -> Result<(), &'static str> {
    // the miner's output first, as the coinbase builder writes it
    let outs: Vec<(i64, &[u8])> = std::iter::once((0i64, &[][..]))
        .chain(tail.iter().copied())
        .collect();
    bundle::check_coinbase(outs.into_iter(), &run()).map_err(|r| r.reason)
}

/// (c) Two payout scripts each get their own output, pays summed in first-paid order.
#[test]
fn each_payout_script_gets_its_own_output() {
    assert_eq!(run(), vec![(S1.to_vec(), 9), (S2.to_vec(), 3)]);
    assert_eq!(check(&[(9, S1), (3, S2)]), Ok(()));
}

/// (b) A record output off by one zatoshi, merged, swapped or missing is refused.
#[test]
fn a_wrong_or_missing_record_output_is_refused() {
    const OUT: &str = "bad-yugen-coinbase-record-output";
    assert_eq!(check(&[(10, S1), (3, S2)]), Err(OUT));
    assert_eq!(check(&[(8, S1), (3, S2)]), Err(OUT));
    assert_eq!(check(&[(9, S1), (2, S2)]), Err(OUT));
    assert_eq!(check(&[(12, S1)]), Err(OUT));
    assert_eq!(check(&[(3, S2), (9, S1)]), Err(OUT));
    // only the miner's output: the run of two is missing
    assert_eq!(check(&[]), Err("bad-yugen-coinbase-records-missing"));
}

/// (a) Over every bundle vector (shared with the spec and ycash6), the claimed records' pay is at
/// most `POT_b = floor(600 * F_b / 1000)` of the applied fees; the includer keeps `F_b - owed`.
#[test]
fn record_pay_is_at_most_sixty_percent_of_the_fees() {
    let mut checked = 0;
    for x in vectors("bundle.json") {
        if x["kind"] != "bundle" {
            continue;
        }
        let b = bundle::decode(&bytes(&x["encoding"])).expect("decodes");
        let mask: Vec<Option<(u64, u64)>> = b
            .records
            .iter()
            .map(|r| {
                let class = yugen_ref::params::BASE_FEE
                    .checked_shl(u32::from(r.transfer.fee_class))
                    .expect("class");
                Some((r.transfer.fee(), class))
            })
            .collect();
        let pay = yugen_ref::safety::bundle_pay(&b.tree, &mask);
        let fees: u64 = b.records.iter().map(|r| r.transfer.fee()).sum();
        assert_eq!(pay.fees, fees);
        assert_eq!(pay.pot, 600 * fees / 1000);
        let owed = pay.owed();
        assert!(owed <= pay.pot, "owed {owed} pot {}", pay.pot);
        let run = bundle::record_run(
            pay.records
                .iter()
                .filter(|r| !r.script.is_empty())
                .map(|r| (r.script.as_slice(), r.pay)),
        )
        .expect("run");
        assert_eq!(run.iter().map(|r| r.1).sum::<u64>(), owed);
        assert!(fees - owed >= fees - pay.pot);
        checked += 1;
    }
    assert!(checked > 0, "no bundle vectors");
}

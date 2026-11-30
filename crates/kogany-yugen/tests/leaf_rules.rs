//! Package Y7: the leaf consensus rules (ycash6 `ApplyBlockInner`'s leaf path,
//! `src/yugen/state.cpp` at `upgrade/yugen` `2e17f797b`), with the Rust counterparts of
//! ycash6's gtests `Yugen.LeafValueCapAndFreeWithdrawal` and `Yugen.DoubleSpendBlockIsAVerdict` (testdata/yugen/CHECKLIST.md), and ycashd's order of the
//! rules where one leaf breaks several.

use std::collections::BTreeSet;

use kogany_yugen::{
    reject::Class,
    state::{Nullifier, PoolRead, PoolTip, Transition},
    yugen_ref::transfer::{Transfer, FIXED_LEN, FLAG_LEAFFEE, FLAG_VB},
};

const ACT: u32 = 32;
/// The pool cap in force at the test block's height: 1,000,000 YEC, every network's.
const CAP: i64 = 100_000_000_000_000;

/// The nullifiers in the pool after the parent.
#[derive(Default)]
struct Pool(BTreeSet<Nullifier>);

impl PoolRead for Pool {
    fn nullifier_height(&self, nf: &Nullifier) -> Option<u32> {
        self.0.contains(nf).then_some(ACT)
    }
}

/// A leaf transfer of fee class 0 with LEAFFEE, anchor slot `slot`, nullifiers from `seed` and
/// value balance `vb` (ycash6 `YugenChain::Leaf`).
fn leaf(slot: u8, seed: u8, vb: i64) -> Transfer {
    let mut b = vec![0u8; FIXED_LEN];
    b[1] = slot;
    let flags = FLAG_LEAFFEE | if vb != 0 { FLAG_VB } else { 0 };
    b[2..4].copy_from_slice(&flags.to_le_bytes());
    b[4] = seed;
    b[36] = seed.wrapping_add(100);
    if vb != 0 {
        b.extend_from_slice(&vb.to_le_bytes());
    }
    Transfer::decode(&b).expect("the test leaf decodes")
}

/// The activation block's state with `B = balance`.
fn after_activation(balance: i64) -> PoolTip {
    let mut tip = Transition::begin(None, ACT, [0; 32], ACT, CAP)
        .expect("begins")
        .finish(None)
        .tip;
    tip.balance = balance;
    tip
}

/// The block at `ACT + 1` over a pool holding `B = balance`; slot 2 resolves to `ACT`.
fn block(tip: &PoolTip) -> Transition {
    Transition::begin(Some(tip), ACT + 1, [1; 32], ACT, CAP).expect("begins")
}

const SLOT: u8 = (ACT / 16) as u8;

fn apply(t: &mut Transition, pool: &Pool, leaf: &Transfer) -> Result<u32, (&'static str, Class)> {
    t.apply_leaf(pool, leaf, |ha| ha == ACT)
        .map_err(|r| (r.reason, r.class))
}

const VERDICT: Class = Class::Consensus { dos: 100 };

#[test]
fn leaf_value_cap_and_free_withdrawal() {
    let cap = CAP;
    let pool = Pool::default();
    let tip = after_activation(0);
    let reason = |l: Transfer| apply(&mut block(&tip), &pool, &l).err().map(|r| r.0);
    assert_eq!(
        reason(leaf(SLOT, 1, -(cap + 1_000_000))),
        Some("bad-yugen-value-cap")
    );
    assert_eq!(reason(leaf(SLOT, 1, -1_000_000)), None);
    // A deposit to exactly cap(h) passes; one zatoshi more does not.
    let fee = i64::try_from(leaf(SLOT, 1, 0).fee()).unwrap();
    assert_eq!(reason(leaf(SLOT, 1, -(cap + fee))), None);
    assert_eq!(
        reason(leaf(SLOT, 1, -(cap + fee + 1))),
        Some("bad-yugen-value-cap")
    );
    // No withdrawal is above a maximum (ycash6 `8fb8b48b7`): the whole of a 20,000 YEC pool
    // leaves in one leaf, and one zatoshi more is the turnstile's.
    let whole = 2_000_000_000_000;
    let rich = after_activation(whole + fee);
    let mut t = block(&rich);
    assert_eq!(apply(&mut t, &pool, &leaf(SLOT, 1, whole)).err(), None);
    assert_eq!(t.balance(), 0);
    assert_eq!(
        apply(&mut block(&rich), &pool, &leaf(SLOT, 1, whole + 1)).err(),
        Some(("bad-yugen-turnstile", VERDICT))
    );
}

#[test]
fn double_spend_block_is_a_verdict() {
    let pool = Pool::default();
    let tip = after_activation(10_000_000);
    let mut t = block(&tip);
    assert_eq!(apply(&mut t, &pool, &leaf(SLOT, 1, 0)), Ok(ACT));
    assert_eq!(
        apply(&mut t, &pool, &leaf(SLOT, 1, 0)),
        Err(("bad-yugen-nullifier-spent", VERDICT))
    );
    // A refused leaf applied nothing: B fell by the first leaf's fee only.
    let fee = i64::try_from(leaf(SLOT, 1, 0).fee()).unwrap();
    assert_eq!(t.balance(), 10_000_000 - fee);
    // Spent in the pool after the parent.
    let mut spent = Pool::default();
    spent.0.insert(leaf(SLOT, 2, 0).nf[1]);
    assert_eq!(
        apply(&mut block(&tip), &spent, &leaf(SLOT, 2, 0)),
        Err(("bad-yugen-nullifier-spent", VERDICT))
    );
}

#[test]
fn the_anchor_must_resolve_on_this_chain() {
    let pool = Pool::default();
    let tip = after_activation(10_000_000);
    // Slot 3 names height 48, above the block.
    assert_eq!(
        apply(&mut block(&tip), &pool, &leaf(SLOT + 1, 1, 0)),
        Err(("bad-yugen-anchor", VERDICT))
    );
    // Resolves, but the chain has no record at the anchor height.
    let refused = block(&tip).apply_leaf(&pool, &leaf(SLOT, 1, 0), |_| false);
    assert_eq!(refused.unwrap_err().reason, "bad-yugen-anchor");
    // At the activation block no anchor resolves.
    let mut at = Transition::begin(None, ACT, [0; 32], ACT, CAP).unwrap();
    assert_eq!(
        apply(&mut at, &pool, &leaf(SLOT, 1, 0)).unwrap_err().0,
        "bad-yugen-anchor"
    );
}

#[test]
fn the_turnstile_pays_every_fee_from_b() {
    let pool = Pool::default();
    let fee = i64::try_from(leaf(SLOT, 1, 0).fee()).unwrap();
    assert_eq!(
        apply(
            &mut block(&after_activation(fee - 1)),
            &pool,
            &leaf(SLOT, 1, 0)
        ),
        Err(("bad-yugen-turnstile", VERDICT))
    );
    assert_eq!(
        apply(&mut block(&after_activation(fee)), &pool, &leaf(SLOT, 1, 0)),
        Ok(ACT)
    );
    // A withdrawal debits vb + fee.
    assert_eq!(
        apply(
            &mut block(&after_activation(fee + 999)),
            &pool,
            &leaf(SLOT, 1, 1_000)
        ),
        Err(("bad-yugen-turnstile", VERDICT))
    );
}

/// ycashd's order: anchor, nullifiers, turnstile, cap (one leaf breaking several rules is
/// refused with the first).
#[test]
fn rules_apply_in_ycashd_order() {
    let cap = CAP;
    let big = 1_000_000_000_000;
    let mut spent = Pool::default();
    spent.0.insert(leaf(SLOT + 1, 1, big).nf[0]);
    spent.0.insert(leaf(SLOT, 1, big).nf[0]);
    let poor = after_activation(0);
    let first = |slot: u8, vb: i64, pool: &Pool| {
        apply(&mut block(&poor), pool, &leaf(slot, 1, vb))
            .unwrap_err()
            .0
    };
    assert_eq!(first(SLOT + 1, big, &spent), "bad-yugen-anchor");
    assert_eq!(first(SLOT, big, &spent), "bad-yugen-nullifier-spent");
    let pool = Pool::default();
    assert_eq!(first(SLOT, big, &pool), "bad-yugen-turnstile");
    assert_eq!(
        first(SLOT, -(cap + 1_000_000), &pool),
        "bad-yugen-value-cap"
    );
}

fn vectors(name: &str) -> Vec<serde_json::Value> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/yugen");
    let text = std::fs::read_to_string(root.join(name)).expect("read vector file");
    let doc: serde_json::Value = serde_json::from_str(&text).expect("vector file is JSON");
    doc["vectors"].as_array().expect("vectors array").clone()
}

fn i64_of(v: &serde_json::Value) -> i64 {
    v.as_str().expect("a decimal string").parse().expect("i64")
}

fn b32(v: &serde_json::Value) -> [u8; 32] {
    hex::decode(v.as_str().expect("hex"))
        .expect("hex decodes")
        .try_into()
        .expect("32 bytes")
}

/// `bundle_rules.json` kind `leaf-connect` (yugen-spec 0.6.0; SPEC-219, SPEC-220): a leaf
/// through the rules in the node's order: the envelope (§7.9 rule 1a), the structure (rule 1b),
/// the deposit balance over its spent coins (rule 1c), then the pool transition. `Malformed` is
/// one of the three shape reasons, `DepositBalance` rule 1c's, `Leaf(SkipNullifier)` the
/// transition's.
#[test]
fn leaf_connect_vectors() {
    use kogany_yugen::{
        envelope::{self, Envelope},
        leaf::{self, Fields},
        params::ANCHOR_WINDOW,
    };
    let (mut applied, mut refused) = (0, 0);
    for x in vectors("bundle_rules.json") {
        if x["kind"] != "leaf-connect" {
            continue;
        }
        let name = x["name"].as_str().expect("name");
        let t = &x["transfer"];
        let vb = i64_of(&t["vb_out"]) - i64_of(&t["vb_in"]);
        let mut transfer = leaf(SLOT, 1, vb);
        transfer.nf = [b32(&t["nf_1"]), b32(&t["nf_2"])];
        assert_eq!(i64::try_from(transfer.fee()).unwrap(), i64_of(&t["fee"]));
        let outputs: Vec<i64> = t["vout"]
            .as_array()
            .expect("vout")
            .iter()
            .map(i64_of)
            .collect();
        let utxos = x["pool"]["utxos"].as_array().expect("utxos");
        let inputs: Vec<i64> = t["vin"]
            .as_array()
            .expect("vin")
            .iter()
            .map(|i| {
                let coin = utxos
                    .iter()
                    .find(|u| u["txid"] == i["txid"] && u["index"] == i["index"])
                    .expect("the input's coin is in the pool");
                i64_of(&coin["value"])
            })
            .collect();
        let mut pool = Pool::default();
        for nf in x["pool"]["nullifiers"].as_array().expect("nullifiers") {
            pool.0.insert(b32(nf));
        }
        let cap = i64_of(&x["env"]["cap"]);
        let mut tip = after_activation(i64_of(&x["pool"]["balance"]));
        tip.height = ACT;
        let mut block = Transition::begin(Some(&tip), ACT + 1, [1; 32], ACT, cap).expect("begins");

        let bytes = transfer.encode();
        let env = Envelope {
            has_inputs: !inputs.is_empty(),
            has_outputs: !outputs.is_empty(),
            has_shielded_parts: false,
            lock_time: 0,
            expiry_height: ACT + ANCHOR_WINDOW,
        };
        let fields = Fields {
            transfer: &bytes,
            proof_a_len: 1,
            proof_b_len: 1,
            has_transparent: env.has_inputs || env.has_outputs,
            has_inputs: env.has_inputs,
            output_values: &outputs,
            serialized_size: bytes.len(),
        };
        let got = envelope::check(&bytes, &env, ACT + 1, ACT)
            .and_then(|()| leaf::check_leaf(&fields).map(|_| ()))
            .and_then(|()| leaf::check_deposit_balance(&transfer, inputs.iter().sum(), &outputs))
            .and_then(|()| {
                block
                    .apply_leaf(&pool, &transfer, |ha| ha == ACT)
                    .map(|_| ())
            });
        let r = &x["result"];
        match r["invalid"].as_str() {
            None => {
                assert_eq!(got.map_err(|r| r.reason), Ok(()), "{name}");
                assert_eq!(
                    block.balance(),
                    i64_of(&r["pool_after"]["balance"]),
                    "{name}"
                );
                assert_eq!(i64::try_from(transfer.fee()).unwrap(), i64_of(&r["fees"]));
                applied += 1;
            }
            Some(invalid) => {
                let reject = got.expect_err(name);
                assert_eq!(reject.misbehavior_score(), 100, "{name}");
                let same = match invalid {
                    "Malformed" => matches!(
                        reject.reason,
                        "bad-yugen-leaf-withdrawal-inputs"
                            | "bad-yugen-leaf-withdrawal-outputs"
                            | "bad-yugen-leaf-transparent-without-vb"
                    ),
                    "DepositBalance(0)" => reject.reason == "bad-yugen-leaf-deposit-balance",
                    "Leaf(SkipNullifier)" => reject.reason == "bad-yugen-nullifier-spent",
                    other => panic!("{name}: an unexpected refusal {other}"),
                };
                assert!(same, "{name}: {invalid} expected, got {}", reject.reason);
                refused += 1;
            }
        }
    }
    assert_eq!((applied, refused), (3, 9));
}

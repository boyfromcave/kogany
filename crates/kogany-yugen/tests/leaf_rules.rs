//! Package Y7: the leaf consensus rules (ycash6 `ApplyBlockInner`'s leaf path,
//! `src/yugen/state.cpp` at `upgrade/yugen` `2e17f797b`), with the Rust counterparts of
//! ycash6's gtests `Yugen.RatchetAndOutflowCapVectors`, `Yugen.LeafValueCapAndGrossCap` and
//! `Yugen.DoubleSpendBlockIsAVerdict` (testdata/yugen/CHECKLIST.md), and ycashd's order of the
//! rules where one leaf breaks several.

use std::collections::BTreeSet;

use kogany_yugen::{
    caps::{self, RATCHET_C0, RATCHET_P},
    reject::Class,
    state::{Nullifier, PoolRead, PoolTip, Transition},
    yugen_ref::transfer::{Transfer, FIXED_LEN, FLAG_LEAFFEE, FLAG_VB},
};

const ACT: u32 = 32;

fn vectors(name: &str) -> Vec<serde_json::Value> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/yugen");
    let text = std::fs::read_to_string(root.join(name)).expect("read vector file");
    let doc: serde_json::Value = serde_json::from_str(&text).expect("vector file is JSON");
    doc["vectors"].as_array().expect("vectors array").clone()
}

fn u64_of(v: &serde_json::Value) -> u64 {
    v.as_str().expect("a decimal string").parse().expect("u64")
}

#[test]
fn ratchet_and_outflow_cap_vectors() {
    let (mut ratchet, mut outflow, mut windows) = (0, 0, 0);
    for x in vectors("safety.json") {
        match x["kind"].as_str() {
            // No frozen mode on this line (h' = h), as ycash6 skips those vectors.
            Some("ratchet") if x["frozen_at"].is_null() => {
                let cap = caps::ratchet_cap(
                    x["h"].as_i64().expect("h"),
                    x["h0"].as_i64().expect("h0"),
                    u64_of(&x["c0"]),
                    u32::try_from(x["p"].as_u64().expect("p")).expect("p fits"),
                    u64_of(&x["cmax"]),
                );
                assert_eq!(cap, u64_of(&x["cap"]), "{x}");
                ratchet += 1;
            }
            Some("outflow-caps") => {
                assert_eq!(
                    caps::outflow_k(u64_of(&x["cap_at_window_start"])),
                    u64_of(&x["k"])
                );
                outflow += 1;
                if let (Some(h), Some(h0)) = (x["h"].as_u64(), x["h0"].as_u64()) {
                    let (h, h0) = (u32::try_from(h).unwrap(), u32::try_from(h0).unwrap());
                    let start = u32::try_from(x["window_start"].as_u64().unwrap()).unwrap();
                    assert_eq!(caps::window_start(h, h0), start, "{x}");
                    assert_eq!(
                        caps::value_cap(start, h0),
                        u64_of(&x["cap_at_window_start"])
                    );
                    assert_eq!(caps::gross_cap(h, h0), u64_of(&x["k"]), "{x}");
                    windows += 1;
                }
            }
            _ => {}
        }
    }
    assert!(ratchet > 0 && outflow > 0 && windows > 0);
}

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
    let mut tip = Transition::begin(None, ACT, [0; 32], ACT)
        .expect("begins")
        .finish(None)
        .tip;
    tip.balance = balance;
    tip
}

/// The block at `ACT + 1` over a pool holding `B = balance`; slot 2 resolves to `ACT`.
fn block(tip: &PoolTip) -> Transition {
    Transition::begin(Some(tip), ACT + 1, [1; 32], ACT).expect("begins")
}

const SLOT: u8 = (ACT / 16) as u8;

fn apply(t: &mut Transition, pool: &Pool, leaf: &Transfer) -> Result<u32, (&'static str, Class)> {
    t.apply_leaf(pool, leaf, |ha| ha == ACT)
        .map_err(|r| (r.reason, r.class))
}

const VERDICT: Class = Class::Consensus { dos: 100 };

#[test]
fn leaf_value_cap_and_gross_cap() {
    let cap = i64::try_from(caps::value_cap(ACT + 1, ACT)).unwrap();
    let k = i64::try_from(caps::gross_cap(ACT + 1, ACT)).unwrap();
    assert_eq!(caps::value_cap(ACT, ACT), RATCHET_C0);
    assert_eq!(
        cap,
        i64::try_from(RATCHET_C0 + RATCHET_C0 / u64::from(RATCHET_P)).unwrap()
    );
    assert_eq!(k, i64::try_from(RATCHET_C0 / 8).unwrap());
    let pool = Pool::default();
    let tip = after_activation(0);
    let reason = |l: Transfer| apply(&mut block(&tip), &pool, &l).err().map(|r| r.0);
    assert_eq!(
        reason(leaf(SLOT, 1, -(cap + 1_000_000))),
        Some("bad-yugen-value-cap")
    );
    assert_eq!(
        reason(leaf(SLOT, 1, k + 1)),
        Some("bad-yugen-withdrawal-above-k")
    );
    assert_eq!(reason(leaf(SLOT, 1, -1_000_000)), None);
    // A deposit to exactly cap(h) passes; the withdrawal of exactly K passes over a pool that
    // holds it and the fee.
    let fee = i64::try_from(leaf(SLOT, 1, 0).fee()).unwrap();
    assert_eq!(reason(leaf(SLOT, 1, -(cap + fee))), None);
    let rich = after_activation(k + fee);
    assert_eq!(
        apply(&mut block(&rich), &pool, &leaf(SLOT, 1, k)).err(),
        None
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
    let mut at = Transition::begin(None, ACT, [0; 32], ACT).unwrap();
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

/// ycashd's order: anchor, nullifiers, K, turnstile, cap (one leaf breaking several rules is
/// refused with the first).
#[test]
fn rules_apply_in_ycashd_order() {
    let k = i64::try_from(caps::gross_cap(ACT + 1, ACT)).unwrap();
    let mut spent = Pool::default();
    spent.0.insert(leaf(SLOT + 1, 1, k + 1).nf[0]);
    spent.0.insert(leaf(SLOT, 1, k + 1).nf[0]);
    let poor = after_activation(0);
    let first = |slot: u8, vb: i64, pool: &Pool| {
        apply(&mut block(&poor), pool, &leaf(slot, 1, vb))
            .unwrap_err()
            .0
    };
    assert_eq!(first(SLOT + 1, k + 1, &spent), "bad-yugen-anchor");
    assert_eq!(first(SLOT, k + 1, &spent), "bad-yugen-nullifier-spent");
    let pool = Pool::default();
    assert_eq!(first(SLOT, k + 1, &pool), "bad-yugen-withdrawal-above-k");
    assert_eq!(first(SLOT, k, &pool), "bad-yugen-turnstile");
}

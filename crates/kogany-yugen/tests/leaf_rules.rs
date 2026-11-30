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

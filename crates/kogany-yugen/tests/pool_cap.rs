//! The pool cap and the running debit through the pool transition (yugen-spec 0.6.0 §13.3.6,
//! SPEC-227; §13.3.2 rule DR, SPEC-228): the replay of `safety.json` kind `pool-cap`, case
//! `block`, and the Rust counterparts of ycash6's gtests `Yugen.PoolCapVectors`,
//! `Yugen.LeafValueCapAndFreeWithdrawal` and `Yugen.BundledDepositAtTheCapAndRunningDebit`
//! (`b5/free-movement`). The schedule itself (case `schedule`, and `cap(h)` of every block
//! case) is replayed where it lives, `zakura-chain` `parameters::yugen_pool_cap`.
//!
//! Copyright (c) 2026 The Ycash developers. Distributed under the MIT software license.

use std::collections::{BTreeMap, BTreeSet};

use kogany_yugen::{
    bundle::{self, Coin, DecideError, DepositCoins, ModuleAnswer},
    envelope::resolve_anchor,
    params::MAX_MONEY,
    state::{BundleApplyError, Nullifier, PoolRead, PoolTip, Transition},
    yugen_ref::{
        bundle::{Bundle, DepositInput, Node, Outpoint, Record},
        transfer::{Transfer, FLAG_LEAFFEE},
    },
};

const YEC: i64 = 100_000_000;
/// Every network's cap from the activation: 1,000,000 YEC.
const CAP: i64 = 1_000_000 * YEC;
const ACT: u32 = 32;

const P2PKH: [u8; 25] = {
    let mut s = [0u8; 25];
    s[0] = 0x76;
    s[1] = 0xa9;
    s[2] = 0x14;
    s[23] = 0x88;
    s[24] = 0xac;
    s
};

fn vectors(name: &str) -> Vec<serde_json::Value> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/yugen");
    let text = std::fs::read_to_string(root.join(name)).expect("read vector file");
    let doc: serde_json::Value = serde_json::from_str(&text).expect("vector file is JSON");
    doc["vectors"].as_array().expect("vectors array").clone()
}

fn i64_of(v: &serde_json::Value) -> i64 {
    v.as_str().expect("a decimal string").parse().expect("i64")
}

/// The nullifiers in the pool after the parent, and the coins of the parent chain.
#[derive(Default)]
struct World {
    nullifiers: BTreeSet<Nullifier>,
    coins: BTreeMap<Outpoint, Coin>,
}

impl PoolRead for World {
    fn nullifier_height(&self, nf: &Nullifier) -> Option<u32> {
        self.nullifiers.contains(nf).then_some(0)
    }
}

impl DepositCoins for World {
    fn coin(&self, o: &Outpoint) -> Option<Coin> {
        self.coins.get(o).cloned()
    }
}

/// A transfer with nullifiers from `seed`, value balance `vb`, fee class 0; a leaf carries
/// `LEAFFEE` (its fee is the base fee plus the leaf proof fee).
fn transfer(seed: u16, vb: i64, leaf: bool, slot: u8) -> Transfer {
    let mut nf = [[0u8; 32]; 2];
    nf[0][..2].copy_from_slice(&seed.to_le_bytes());
    nf[1][..2].copy_from_slice(&seed.to_le_bytes());
    nf[1][31] = 1;
    Transfer {
        fee_class: 0,
        anchor_slot: slot,
        nf,
        cm: [[0; 48]; 2],
        otag: [[0; 8]; 2],
        orec: [[0; 12]; 2],
        itag: [[0; 6]; 2],
        iamt: [[0; 8]; 2],
        value_balance: vb,
        pkg: [None, None],
        canary: false,
        aux_flags: if leaf { FLAG_LEAFFEE } else { 0 },
    }
}

fn vout(outs: &[(u64, &[u8])]) -> Vec<u8> {
    let mut v = Vec::new();
    kogany_yugen::yugen_ref::bundle::write_compact(&mut v, outs.len() as u64);
    for (value, script) in outs {
        v.extend_from_slice(&value.to_le_bytes());
        kogany_yugen::yugen_ref::bundle::write_compact(&mut v, script.len() as u64);
        v.extend_from_slice(script);
    }
    v
}

/// A bundled transfer's record: a deposit spends one coin of exactly its amount (added to
/// `world`), a withdrawal pays one output of its amount, a plain transfer moves no coin.
fn record(world: &mut World, seed: u16, vb: i64) -> Record {
    let t = transfer(seed, vb, false, 0);
    if vb < 0 {
        let mut txid = [0xd0u8; 32];
        txid[..2].copy_from_slice(&seed.to_le_bytes());
        let prevout = Outpoint { txid, index: 0 };
        world.coins.insert(
            prevout,
            Coin {
                value: vb.unsigned_abs(),
                script: P2PKH.to_vec(),
                height: 1,
                coinbase: false,
            },
        );
        Record {
            transfer: t,
            vout: Some(vout(&[])),
            vin: vec![DepositInput {
                prevout,
                script_sig: Vec::new(),
            }],
        }
    } else if vb > 0 {
        Record {
            transfer: t,
            vout: Some(vout(&[(vb.unsigned_abs(), &P2PKH)])),
            vin: Vec::new(),
        }
    } else {
        Record {
            transfer: t,
            vout: None,
            vin: Vec::new(),
        }
    }
}

fn of(records: Vec<Record>) -> Bundle {
    Bundle {
        anchors: Vec::new(),
        tree: Node::Sub {
            count: u8::try_from(records.len()).expect("few"),
            recs: Vec::new(),
        },
        records,
        proof_hash: [[0; 32]; 2],
    }
}

/// The state after the block at `height - 1` with `B = balance`.
fn parent(height: u32, balance: i64) -> PoolTip {
    let mut tip = Transition::begin(None, ACT, [0; 32], ACT, CAP)
        .expect("begins")
        .finish(None)
        .tip;
    tip.height = height - 1;
    tip.balance = balance;
    tip
}

/// One abstract transfer of a block: a leaf or a bundled transfer with value balance `vb`.
#[derive(Clone, Copy, Debug)]
struct Step {
    leaf: bool,
    vb: i64,
}

/// What a block of `steps` does to a pool holding `balance` under `cap` at `height`.
struct Outcome {
    /// Per transfer: `applied`, `skipped`, or the refusal that ends the block.
    steps: Vec<&'static str>,
    /// The block's refusal, if any.
    refusal: Option<&'static str>,
    balance: i64,
    running_debit: i64,
    fees: u64,
    skipped_fees: u64,
}

/// Runs `steps` through the pool transition as a block: a leaf through
/// [`Transition::apply_leaf`], each run of consecutive bundled transfers as one bundle through
/// [`bundle::decide`] and [`Transition::apply_bundle`] (ycash6 `ConnectBundleCoins`, then
/// `ApplyBlockInner`).
fn run_block(height: u32, cap: i64, balance: i64, steps: &[Step]) -> Outcome {
    let slot = (0..=u8::MAX)
        .find(|s| resolve_anchor(*s, height, ACT).is_some())
        .expect("an anchor slot resolves");
    let mut world = World::default();
    let tip = parent(height, balance);
    let mut t = Transition::begin(Some(&tip), height, [7; 32], ACT, cap).expect("begins");
    let mut out = Outcome {
        steps: Vec::new(),
        refusal: None,
        balance,
        running_debit: 0,
        fees: 0,
        skipped_fees: 0,
    };
    let mut i = 0;
    while i < steps.len() && out.refusal.is_none() {
        let seed = u16::try_from(i).expect("few") + 1;
        if steps[i].leaf {
            let leaf = transfer(seed, steps[i].vb, true, slot);
            match t.apply_leaf(&world, &leaf, |_| true) {
                Ok(_) => {
                    out.steps.push("applied");
                    out.fees += leaf.fee();
                }
                Err(r) => {
                    assert_eq!(r.misbehavior_score(), 100, "a verdict, DoS 100");
                    out.steps.push(r.reason);
                    out.refusal = Some(r.reason);
                }
            }
            i += 1;
            continue;
        }
        let run = steps[i..].iter().take_while(|s| !s.leaf).count();
        let records: Vec<Record> = (i..i + run)
            .map(|j| record(&mut world, u16::try_from(j).expect("few") + 1, steps[j].vb))
            .collect();
        let b = of(records);
        let decided = bundle::decide(
            &b,
            height,
            cap,
            &t.pool_at(&world),
            &world,
            &|_| false,
            &|_| false,
            |asked| ModuleAnswer::Known(vec![false; asked.len()]),
        );
        let refusal = match decided {
            Err(DecideError::Rejected(r)) => Some(r),
            Err(other) => panic!("a node fault: {other:?}"),
            Ok(d) => match t.apply_bundle(&world, [seed as u8; 32], &b, &d, |_| None) {
                Ok(_) => {
                    for (r, applied) in b.records.iter().zip(&d.applied) {
                        out.steps.push(if *applied { "applied" } else { "skipped" });
                        if *applied {
                            out.fees += r.transfer.fee();
                        }
                    }
                    out.skipped_fees += d.skipped_fees;
                    None
                }
                Err(BundleApplyError::Rejected(r)) => Some(r),
                Err(BundleApplyError::State(why)) => panic!("a node fault: {why}"),
            },
        };
        if let Some(r) = refusal {
            assert_eq!(r.misbehavior_score(), 100, "a verdict, DoS 100");
            out.refusal = Some(r.reason);
        }
        i += run;
    }
    out.balance = t.balance();
    out.running_debit = t.running_debit();
    out
}

/// `safety.json` kind `pool-cap`, case `block` (ycash6 `Yugen.PoolCapVectors`): every block's
/// verdict with its reason; for a valid block every transfer's step, `B` after, the running
/// debit, the fees and the skipped fees; for an invalid one the steps before the refusal.
#[test]
fn pool_cap_block_vectors() {
    let mut replayed = 0;
    for x in vectors("safety.json") {
        if x["kind"] != "pool-cap" || x["case"] != "block" {
            continue;
        }
        let name = x["name"].as_str().expect("name");
        let steps: Vec<Step> = x["transfers"]
            .as_array()
            .expect("transfers")
            .iter()
            .map(|t| {
                let s = Step {
                    leaf: t["leaf"].as_bool().expect("leaf"),
                    vb: i64_of(&t["vb_out"]) - i64_of(&t["vb_in"]),
                };
                let fee = transfer(1, s.vb, s.leaf, 0).fee();
                assert_eq!(i64::try_from(fee).unwrap(), i64_of(&t["fee"]), "{name}");
                s
            })
            .collect();
        let h = u32::try_from(x["h"].as_u64().expect("h")).expect("h");
        let got = run_block(h, i64_of(&x["cap"]), i64_of(&x["balance_before"]), &steps);
        let want: Vec<&str> = x["steps"]
            .as_array()
            .expect("steps")
            .iter()
            .map(|s| s["result"].as_str().expect("result"))
            .collect();
        let result = x["result"].as_str().expect("result");
        if result == "valid" {
            assert_eq!(got.refusal, None, "{name}");
            assert_eq!(got.steps, want, "{name}");
            assert_eq!(got.balance, i64_of(&x["balance_after"]), "{name}");
            assert_eq!(got.running_debit, i64_of(&x["running_debit"]), "{name}");
            assert_eq!(i64::try_from(got.fees).unwrap(), i64_of(&x["fees"]));
            assert_eq!(
                i64::try_from(got.skipped_fees).unwrap(),
                i64_of(&x["skipped_fees"]),
                "{name}"
            );
        } else {
            assert_eq!(got.refusal, Some(result), "{name}");
            // The transfers before the refused one (a bundle is refused whole).
            let before = got.steps.iter().take_while(|s| **s == "applied").count();
            assert!(want[..before].iter().all(|s| *s == "applied"), "{name}");
            assert_eq!(*want.last().expect("a step"), result, "{name}");
        }
        replayed += 1;
    }
    assert_eq!(replayed, 30);
}

const LEAF_FEE: i64 = 255_600;
const BUNDLED_FEE: i64 = 100_000;

fn leaf(vb: i64) -> Step {
    Step { leaf: true, vb }
}

fn bundled(vb: i64) -> Step {
    Step { leaf: false, vb }
}

/// ycash6 `Yugen.LeafValueCapAndFreeWithdrawal`: a leaf deposit below, at and one zatoshi
/// above the cap; a withdrawal with the pool at the cap; a deposit of 100,000 YEC and the
/// withdrawal of the whole balance by one leaf and by one bundled transfer.
#[test]
fn a_deposit_of_100_000_yec_and_a_whole_balance_withdrawal() {
    let h = 500_000;
    // 100,000 YEC into an empty pool: the fee is paid from the deposit.
    let deposit = 100_000 * YEC;
    let got = run_block(h, CAP, 0, &[leaf(-deposit)]);
    assert_eq!((got.refusal, got.balance), (None, deposit - LEAF_FEE));
    // The whole balance leaves in one leaf, in the very next transfer of the same block too.
    let whole = deposit - 2 * LEAF_FEE;
    let got = run_block(h, CAP, 0, &[leaf(-deposit), leaf(whole)]);
    assert_eq!((got.refusal, got.balance, got.running_debit), (None, 0, 0));
    let got = run_block(h, CAP, deposit - LEAF_FEE, &[leaf(whole)]);
    assert_eq!((got.refusal, got.balance), (None, 0));
    // One zatoshi more is the turnstile's, the only bound on a withdrawal.
    let got = run_block(h, CAP, deposit - LEAF_FEE, &[leaf(whole + 1)]);
    assert_eq!(got.refusal, Some("bad-yugen-turnstile"));
    // By one bundled transfer.
    let whole = deposit - LEAF_FEE - BUNDLED_FEE;
    let got = run_block(h, CAP, deposit - LEAF_FEE, &[bundled(whole)]);
    assert_eq!((got.refusal, got.balance), (None, 0));
    assert_eq!(got.steps, ["applied"]);
    // The whole of a pool at the cap leaves in one leaf: no withdrawal is tested against it.
    let got = run_block(h, CAP, CAP, &[leaf(CAP - LEAF_FEE)]);
    assert_eq!((got.refusal, got.balance), (None, 0));

    // A leaf deposit to exactly the cap, and one zatoshi above it.
    let room = 5_000 * YEC;
    let got = run_block(h, CAP, CAP - room, &[leaf(-(room + LEAF_FEE))]);
    assert_eq!((got.refusal, got.balance), (None, CAP));
    let got = run_block(h, CAP, CAP - room, &[leaf(-(room + LEAF_FEE + 1))]);
    assert_eq!(got.refusal, Some("bad-yugen-value-cap"));
}

/// A cap of 21,000,000 YEC (`MAX_MONEY`, the most a release can raise it to): a deposit to
/// exactly it is applied, one zatoshi past it is the turnstile's (never the cap's), and a
/// bundled one is skipped.
#[test]
fn a_cap_of_21_000_000_yec() {
    let (h, cap) = (500_000, MAX_MONEY);
    assert_eq!(cap, 21_000_000 * YEC);
    let before = MAX_MONEY - YEC;
    let got = run_block(h, cap, before, &[leaf(-(YEC + LEAF_FEE))]);
    assert_eq!((got.refusal, got.balance), (None, MAX_MONEY));
    let got = run_block(h, cap, before, &[leaf(-(YEC + LEAF_FEE + 1))]);
    assert_eq!(got.refusal, Some("bad-yugen-turnstile"));
    let got = run_block(
        h,
        cap,
        before,
        &[bundled(-(YEC + BUNDLED_FEE + 1)), bundled(0)],
    );
    assert_eq!(got.refusal, None);
    assert_eq!(got.steps, ["skipped", "applied"]);
    assert_eq!(got.skipped_fees, 100_000);
    // The whole 21,000,000 YEC in by one bundled transfer and out by one leaf, in one block.
    let got = run_block(
        h,
        cap,
        0,
        &[
            bundled(-MAX_MONEY),
            leaf(MAX_MONEY - BUNDLED_FEE - LEAF_FEE),
        ],
    );
    assert_eq!((got.refusal, got.balance, got.running_debit), (None, 0, 0));
}

/// A raise height: the cap of a block is that of its own height. The same deposit is refused
/// (a leaf) or skipped (bundled) one block before the raise and applied at it. (The reorg
/// across the raise is `zakura-state`'s test, on a chain.)
#[test]
fn a_deposit_across_a_raise_height() {
    let (low, high, raise) = (CAP, 5 * CAP, 600_000);
    let cap = |h: u32| if h >= raise { high } else { low };
    let before = CAP - YEC;
    let big = 2 * CAP;
    let got = run_block(raise - 1, cap(raise - 1), before, &[leaf(-big)]);
    assert_eq!(got.refusal, Some("bad-yugen-value-cap"));
    let got = run_block(raise, cap(raise), before, &[leaf(-big)]);
    assert_eq!((got.refusal, got.balance), (None, before + big - LEAF_FEE));
    let two = [bundled(0), bundled(-big)];
    let got = run_block(raise - 1, cap(raise - 1), before, &two);
    assert_eq!(got.steps, ["applied", "skipped"]);
    let got = run_block(raise, cap(raise), before, &two);
    assert_eq!(got.steps, ["applied", "applied"]);
}

/// ycash6 `Yugen.BundledDepositAtTheCapAndRunningDebit`: S3 reads `B` as the block's earlier
/// transfers left it, a leaf's included; and SPEC-228 holds where a bundle's withdrawals are
/// applied before any turnstile (the decision), with the turnstile's reason.
#[test]
fn bundled_deposits_at_the_cap_and_the_running_debit() {
    let h = 500_000;
    // A leaf withdrawal makes room for a later bundled deposit of the same block.
    let got = run_block(
        h,
        CAP,
        CAP,
        &[leaf(5 * YEC), bundled(-(5 * YEC + LEAF_FEE + BUNDLED_FEE))],
    );
    assert_eq!(got.steps, ["applied", "applied"]);
    assert_eq!(got.balance, CAP);
    // Before the withdrawal it is skipped, and a bundle of it alone applies nothing.
    let got = run_block(h, CAP, CAP, &[bundled(-YEC), leaf(5 * YEC)]);
    assert_eq!(got.refusal, Some("bad-yugen-bundle-none-applied"));

    // The decision alone: two bundled withdrawals of MAX_MONEY each take the running debit
    // past MAX_MONEY at the second, before any balance is read.
    let mut world = World::default();
    let b = of(vec![
        record(&mut world, 1, MAX_MONEY - BUNDLED_FEE),
        record(&mut world, 2, MAX_MONEY),
    ]);
    let tip = parent(h, MAX_MONEY);
    let t = Transition::begin(Some(&tip), h, [7; 32], ACT, MAX_MONEY).expect("begins");
    let decided = bundle::decide(
        &b,
        h,
        MAX_MONEY,
        &t.pool_at(&world),
        &world,
        &|_| false,
        &|_| false,
        |asked| ModuleAnswer::Known(vec![false; asked.len()]),
    );
    match decided {
        Err(DecideError::Rejected(r)) => {
            assert_eq!(
                (r.reason, r.misbehavior_score()),
                ("bad-yugen-turnstile", 100)
            )
        }
        other => panic!("refused: {other:?}"),
    }
}

//! Package Y8: bundle decoding and the bundle rules' decisions, with the Rust counterparts of
//! ycash6's gtests `Yugen.BundleVectors`, `Yugen.DecodeRecordManyInputsIsFast`,
//! `Yugen.BundleImmatureCoinbaseDeposit`, `Yugen.BundleCoinbaseDepositSkipped`,
//! `Yugen.BundleRecordInputTrackedByModule`, `Yugen.BundlePreScanStopsAtFailingTransfer`,
//! `Yugen.BundleDepositSpentNullifier` and `Yugen.BundleDecisionsMatchAskEveryCoin` at the
//! level of the decision (testdata/yugen/CHECKLIST.md), and the replay of `yugen-spec`
//! `bundle.json` and of `bundle_rules.json`'s `connect` and `weight` kinds.
//!
//! Copyright (c) 2026 The Ycash developers. Distributed under the MIT software license.

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
};

use kogany_yugen::{
    bundle::{self, Coin, DecideError, DepositCoins, ModuleAnswer, PoolAtBundle},
    envelope::{self, Envelope},
    leaf::{self, Fields},
    reject::Class,
    state::Nullifier,
    weight,
    yugen_ref::{
        bundle::{Bundle, DepositInput, Node, Outpoint, Record},
        transfer::Transfer,
    },
};

fn vectors(name: &str) -> Vec<serde_json::Value> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/yugen");
    let text = std::fs::read_to_string(root.join(name)).expect("the vector file is committed");
    let doc: serde_json::Value = serde_json::from_str(&text).expect("vector file is JSON");
    doc["vectors"].as_array().expect("vectors array").clone()
}

fn num(v: &serde_json::Value) -> u64 {
    v.as_u64()
        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        .expect("a number or a decimal string")
}

fn bytes(v: &serde_json::Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex")).expect("hex decodes")
}

fn b32(v: &serde_json::Value) -> [u8; 32] {
    bytes(v).try_into().expect("32 bytes")
}

fn bundle_fields(transfer: &[u8]) -> Fields<'_> {
    Fields {
        transfer,
        proof_a_len: 0,
        proof_b_len: 0,
        has_transparent: false,
        has_inputs: false,
        output_values: &[],
        serialized_size: transfer.len().saturating_add(32),
    }
}

/// `Yugen.BundleVectors`: kogany decodes with the reference's full §15.1 decoder, so every
/// `decode-reject` is refused with exactly the spec's error, a verdict (ycashd refuses the
/// same 52: 32 in its node's reading, 20 at connect through its helper's B1, `proofs_bound`).
#[test]
fn bundle_vectors() {
    let (mut rejects, mut bundles, mut inputs, mut envelopes, mut scripts) = (0, 0, 0, 0, 0);
    for x in vectors("bundle.json") {
        let name = x["name"].as_str().unwrap_or_default();
        match x["kind"].as_str().expect("kind") {
            "decode-reject" => {
                let enc = bytes(&x["encoding"]);
                let e = kogany_yugen::yugen_ref::bundle::Bundle::decode(&enc).expect_err("refused");
                assert_eq!(
                    format!("{e:?}"),
                    x["error"].as_str().expect("error"),
                    "{name}"
                );
                let r = bundle::check_encoding(&enc).expect_err("refused");
                assert_eq!(r.class, Class::Consensus { dos: 100 }, "{name}");
                assert_eq!(r.reason, bundle::decode_reason(e), "{name}");
                rejects += 1;
            }
            "bundle" => {
                let enc = bytes(&x["encoding"]);
                let b = bundle::decode(&enc).expect("decodes");
                let h = u32::try_from(num(&x["height"])).expect("a height");
                leaf::check_structure(&bundle_fields(&enc)).expect("structure");
                let env = Envelope {
                    has_inputs: false,
                    has_outputs: false,
                    has_shielded_parts: false,
                    lock_time: 0,
                    expiry_height: u32::try_from(num(&x["expiry_height"])).expect("a height"),
                };
                envelope::check(&enc, &env, h, 4096).expect("envelope");
                let all = vec![true; b.records.len()];
                let outs = bundle::record_outputs(&b, &all);
                let want = x["outputs"].as_array().expect("outputs");
                assert_eq!(outs.len(), want.len(), "{name}");
                for (j, (o, w)) in outs.iter().zip(want).enumerate() {
                    assert_eq!(num(&w["index"]), j as u64, "{name}");
                    let (value, script) = o.as_ref().expect("applied");
                    assert_eq!(*value, num(&w["value"]), "{name}");
                    assert_eq!(
                        hex::encode(script),
                        w["script"].as_str().expect("s"),
                        "{name}"
                    );
                }
                // Indices never move: a skipped transfer's outputs are null, not removed.
                let none = bundle::record_outputs(&b, &vec![false; b.records.len()]);
                assert_eq!(none.len(), want.len());
                assert!(none.iter().all(Option::is_none));
                let tv = x["transfers"].as_array().expect("transfers");
                assert_eq!(tv.len(), b.records.len(), "{name}");
                for (t, r) in tv.iter().zip(&b.records) {
                    let ins = t["inputs"].as_array().expect("inputs");
                    assert_eq!(ins.len(), r.vin.len(), "{name}");
                    if ins.is_empty() {
                        continue;
                    }
                    let th: [u8; 48] = bytes(&t["transfer_hash"]).try_into().expect("48");
                    let prevouts: Vec<Outpoint> = ins
                        .iter()
                        .map(|i| Outpoint {
                            txid: b32(&i["txid"]),
                            index: u32::try_from(num(&i["index"])).expect("index"),
                        })
                        .collect();
                    for (k, (i, vin)) in ins.iter().zip(&r.vin).enumerate() {
                        assert_eq!(vin.prevout, prevouts[k], "{name}");
                        assert_eq!(
                            hex::encode(&vin.script_sig),
                            i["script_sig"].as_str().expect("s")
                        );
                        let d = bundle::deposit_sighash(
                            u32::try_from(num(&x["branch_id"])).expect("branch"),
                            u8::try_from(num(&x["network"])).expect("network"),
                            &th,
                            &prevouts,
                            u32::try_from(k).expect("k"),
                            num(&i["amount"]),
                            &bytes(&i["script_code"]),
                        );
                        assert_eq!(
                            hex::encode(d),
                            i["sighash"].as_str().expect("s"),
                            "{name} {k}"
                        );
                        inputs += 1;
                    }
                }
                bundles += 1;
            }
            "envelope" if x["tx"].as_str() == Some("bundle") => {
                let enc = bytes(&x["encoding"]);
                let f = &x["fields"];
                let env = Envelope {
                    has_inputs: num(&f["vin"]) != 0,
                    has_outputs: num(&f["vout"]) != 0,
                    has_shielded_parts: f["shielded"].as_bool().expect("shielded"),
                    lock_time: u32::try_from(num(&f["lock_time"])).expect("lock time"),
                    expiry_height: u32::try_from(num(&f["expiry_height"])).expect("expiry"),
                };
                let h = u32::try_from(num(&x["height"])).expect("a height");
                let mut fields = bundle_fields(&enc);
                fields.has_transparent = env.has_inputs || env.has_outputs;
                let got = match leaf::check_structure(&fields)
                    .and_then(|()| envelope::check(&enc, &env, h, 4096))
                {
                    Ok(()) => "ok",
                    Err(r) if r.reason.contains("transparent") => "Transparent",
                    Err(r) if r.reason.contains("shielded") => "Shielded",
                    Err(r) if r.reason.contains("locktime") => "LockTime",
                    Err(r) if r.reason.contains("expiry") => "Expiry",
                    Err(r) => r.reason,
                };
                // `Anchor`: rule B2 refuses it, not the envelope (ycash6 likewise).
                let want = x["result"].as_str().expect("result");
                assert_eq!(got, if want == "Anchor" { "ok" } else { want }, "{name}");
                envelopes += 1;
            }
            "envelope" => envelopes += 1, // leaf envelopes: `structure.rs` (Y3)
            "deposit-script" => {
                assert_eq!(
                    bundle::deposit_script_ok(&bytes(&x["script"])),
                    x["accepted"].as_bool().expect("accepted"),
                    "{name}"
                );
                scripts += 1;
            }
            _ => {}
        }
    }
    assert_eq!(rejects, 52);
    assert_eq!(bundles, 18);
    assert_eq!(inputs, 6);
    assert_eq!(envelopes, 35);
    assert_eq!(scripts, 9);
}

/// A deposit bundle of one record with `n` inputs (index 0, empty scriptSig), from a deposit
/// vector of `bundle.json`.
fn deposit_bundle(n: usize) -> Bundle {
    let x = vectors("bundle.json")
        .into_iter()
        .find(|x| {
            x["kind"] == "bundle"
                && x["transfers"].as_array().is_some_and(|t| {
                    t.iter()
                        .any(|t| !t["inputs"].as_array().expect("i").is_empty())
                })
        })
        .expect("a deposit bundle vector");
    let mut b = bundle::decode(&bytes(&x["encoding"])).expect("decodes");
    let r = b
        .records
        .iter_mut()
        .find(|r| r.transfer.value_balance < 0)
        .expect("a deposit");
    r.vin = (0..n)
        .map(|i| {
            let mut txid = [0u8; 32];
            txid[..4].copy_from_slice(&u32::try_from(i).expect("small").to_le_bytes());
            DepositInput {
                prevout: Outpoint { txid, index: 0 },
                script_sig: Vec::new(),
            }
        })
        .collect();
    b
}

/// `Yugen.DecodeRecordManyInputsIsFast` (review C-1): a deposit record of 53,000 inputs decodes
/// in well under a second; a repeated prevout is `Vin`; the same txid at another index is not.
#[test]
// A wall-clock bound is the point of this test (review C-1).
#[allow(clippy::disallowed_types)]
fn decode_record_many_inputs_is_fast() {
    const N: usize = 53_000;
    let b = deposit_bundle(N);
    let enc = b.encode();
    let t0 = std::time::Instant::now();
    let d = bundle::decode(&enc).expect("decodes");
    let ms = t0.elapsed().as_millis();
    assert!(ms < 1000, "decode of {N} inputs took {ms} ms");
    let deposit = d
        .records
        .iter()
        .find(|r| r.transfer.value_balance < 0)
        .expect("d");
    assert_eq!(deposit.vin.len(), N);

    let mut repeated = b.clone();
    let r = repeated
        .records
        .iter_mut()
        .find(|r| r.transfer.value_balance < 0)
        .expect("d");
    let first = r.vin[0].clone();
    *r.vin.last_mut().expect("inputs") = first;
    assert_eq!(
        bundle::decode(&repeated.encode())
            .expect_err("repeated")
            .reason,
        "bad-yugen-bundle-vin"
    );
    let r = repeated
        .records
        .iter_mut()
        .find(|r| r.transfer.value_balance < 0)
        .expect("d");
    r.vin.last_mut().expect("inputs").prevout.index = 1;
    bundle::decode(&repeated.encode()).expect("another index is another input");
}

// ---------------------------------------------------------------- the decisions

const P2PKH: [u8; 25] = {
    let mut s = [0u8; 25];
    s[0] = 0x76;
    s[1] = 0xa9;
    s[2] = 0x14;
    s[23] = 0x88;
    s[24] = 0xac;
    s
};

#[derive(Default)]
struct World {
    nullifiers: BTreeSet<Nullifier>,
    balance: i64,
    coins: BTreeMap<Outpoint, Coin>,
    asked: RefCell<Vec<Vec<Outpoint>>>,
}

impl PoolAtBundle for World {
    fn nullifier_spent(&self, nf: &Nullifier) -> bool {
        self.nullifiers.contains(nf)
    }
    fn balance(&self) -> i64 {
        self.balance
    }
    fn running_debit(&self) -> i64 {
        0
    }
}

impl DepositCoins for World {
    fn coin(&self, o: &Outpoint) -> Option<Coin> {
        self.coins.get(o).cloned()
    }
}

fn op(i: u8) -> Outpoint {
    Outpoint {
        txid: [i; 32],
        index: 0,
    }
}

/// A P2SH script: a coin no deposit may spend (§15.5).
const P2SH: [u8; 23] = {
    let mut s = [0u8; 23];
    s[0] = 0xa9;
    s[1] = 0x14;
    s[22] = 0x87;
    s
};

fn coin(value: u64, height: u32, coinbase: bool) -> Coin {
    Coin {
        value,
        script: P2PKH.to_vec(),
        height,
        coinbase,
    }
}

fn transfer(nf: u8, vb: i64, fee_class: u8) -> Transfer {
    Transfer {
        fee_class,
        anchor_slot: 0,
        nf: [[nf; 32], [nf.wrapping_add(100); 32]],
        cm: [[0; 48]; 2],
        otag: [[0; 8]; 2],
        orec: [[0; 12]; 2],
        itag: [[0; 6]; 2],
        iamt: [[0; 8]; 2],
        value_balance: vb,
        pkg: [None, None],
        canary: false,
        aux_flags: 0,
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

/// A deposit record of `amount` from `ins`, with change outputs.
fn deposit(nf: u8, amount: u64, ins: &[Outpoint], change: &[(u64, &[u8])]) -> Record {
    Record {
        transfer: transfer(nf, -i64::try_from(amount).expect("small"), 0),
        vout: Some(vout(change)),
        vin: ins
            .iter()
            .map(|p| DepositInput {
                prevout: *p,
                script_sig: Vec::new(),
            })
            .collect(),
    }
}

fn plain(nf: u8) -> Record {
    Record {
        transfer: transfer(nf, 0, 0),
        vout: None,
        vin: Vec::new(),
    }
}

fn withdrawal(nf: u8, outs: &[(u64, &[u8])]) -> Record {
    let sum: u64 = outs.iter().map(|o| o.0).sum();
    Record {
        transfer: transfer(nf, i64::try_from(sum).expect("small"), 0),
        vout: Some(vout(outs)),
        vin: Vec::new(),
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

const H: u32 = 5000;
const K: u64 = 125_000_000_000;
const CAP: i64 = 1_000_000_000_000;

fn no_module_outputs(_: &[u8]) -> bool {
    false
}

fn unlocked(_: &Outpoint) -> bool {
    false
}

fn decide_with(
    w: &World,
    b: &Bundle,
    tracked: impl Fn(&Outpoint) -> bool,
) -> Result<bundle::Decision, DecideError> {
    bundle::decide(b, H, CAP, w, w, &no_module_outputs, &unlocked, |asked| {
        w.asked.borrow_mut().push(asked.to_vec());
        ModuleAnswer::Known(asked.iter().map(&tracked).collect())
    })
}

fn world() -> World {
    let mut w = World {
        balance: 500_000_000_000,
        ..Default::default()
    };
    w.coins.insert(op(1), coin(3_000_000_000, 10, false));
    w.coins.insert(op(2), coin(2_000_000_000, 10, false));
    w
}

/// `Yugen.BundleCoinbaseDepositSkipped` and `Yugen.BundleImmatureCoinbaseDeposit` (N-D13): a
/// coinbase coin, mature or not, is an S2 skip; so is a coin created in this block.
#[test]
fn coinbase_and_same_block_coins_are_skipped() {
    let mut w = world();
    w.coins.insert(op(3), coin(1_000_000_000, 10, true));
    w.coins.insert(op(4), coin(1_000_000_000, H - 1, true));
    w.coins.insert(op(5), coin(1_000_000_000, H, false));
    for p in [op(3), op(4), op(5)] {
        let b = of(vec![deposit(1, 1_000_000_000, &[p], &[]), plain(2)]);
        let d = decide_with(&w, &b, |_| false).expect("decided");
        assert_eq!(d.applied, vec![false, true]);
        assert!(d.spent[0].is_empty());
        assert_eq!(d.skipped_fees, 100_000);
    }
    // None of them was worth asking the module about.
    assert!(w.asked.borrow().is_empty());
}

/// `Yugen.BundleRecordInputTrackedByModule` (N-D12): a coin the module tracks after the parent
/// is an S2 skip; the module is asked once, about every eligible deposit's coins in order.
#[test]
fn a_coin_the_module_tracks_is_skipped() {
    let w = world();
    let b = of(vec![
        deposit(1, 3_000_000_000, &[op(1)], &[]),
        deposit(2, 2_000_000_000, &[op(2)], &[]),
    ]);
    let d = decide_with(&w, &b, |p| *p == op(2)).expect("decided");
    assert_eq!(d.applied, vec![true, false]);
    assert_eq!(*w.asked.borrow(), vec![vec![op(1), op(2)]]);
    assert_eq!(d.prevouts(), vec![op(1)]);
    assert_eq!(d.transparent_delta, -3_000_000_000);
}

/// The module cannot answer: no verdict, a fault of this node (ycashd `yugen-module-unknown`,
/// which stops kogany, M5-D9); a deposit skipped for another reason needs no answer.
#[test]
fn an_unknown_module_answer_is_a_fault_unless_the_deposit_is_skipped() {
    let mut w = world();
    let b = of(vec![deposit(1, 3_000_000_000, &[op(1)], &[])]);
    let unknown = |w: &World, b: &Bundle| {
        bundle::decide(b, H, CAP, w, w, &no_module_outputs, &unlocked, |_| {
            ModuleAnswer::Unknown
        })
    };
    assert_eq!(unknown(&w, &b), Err(DecideError::ModuleUnknown));
    // A short answer is no answer.
    let short = bundle::decide(&b, H, CAP, &w, &w, &no_module_outputs, &unlocked, |_| {
        ModuleAnswer::Known(Vec::new())
    });
    assert_eq!(short, Err(DecideError::ModuleUnknown));
    w.nullifiers.insert([1; 32]);
    assert_eq!(unknown(&w, &b).expect("S1 decides").applied, vec![false]);
}

/// `Yugen.BundlePreScanStopsAtFailingTransfer`: the module is not asked about deposits at or
/// after the first transfer that fails the bundle, and the bundle fails with that reason.
#[test]
fn the_pre_scan_stops_at_a_failing_transfer() {
    let w = world();
    let reads = |s: &[u8]| s == [0x6a, 0x02, b'Y', b'V'];
    let act: &[u8] = &[0x6a, 0x02, b'Y', b'V'];
    let b = of(vec![
        deposit(1, 3_000_000_000, &[op(1)], &[]),
        withdrawal(3, &[(1_000, act)]),
        deposit(2, 2_000_000_000, &[op(2)], &[]),
    ]);
    let r = bundle::decide(&b, H, CAP, &w, &w, &reads, &unlocked, |asked| {
        w.asked.borrow_mut().push(asked.to_vec());
        ModuleAnswer::Known(vec![false; asked.len()])
    });
    match r {
        Err(DecideError::Rejected(r)) => {
            assert_eq!(r.reason, "bad-yugen-bundle-record-output");
            assert_eq!(r.misbehavior_score(), 100);
        }
        other => panic!("refused: {other:?}"),
    }
    assert_eq!(*w.asked.borrow(), vec![vec![op(1)]]);
    // No withdrawal is above a maximum (ycash6 `8fb8b48b7`): one of the old `K` plus one and
    // one of a thousand times it are decided as any other (the turnstile is the transition's).
    for amount in [K + 1, 1_000 * K] {
        let big = of(vec![withdrawal(3, &[(amount, &P2PKH)])]);
        let d = decide_with(&w, &big, |_| false).expect("no maximum");
        assert_eq!(d.applied, vec![true]);
    }
}

/// `Yugen.BundleDepositSpentNullifier`: a deposit whose nullifier is spent is skipped and keeps
/// its coin, which a later deposit of the same bundle may then spend; one coin deposited twice
/// is spent once.
#[test]
fn spent_nullifiers_and_spent_coins_skip() {
    let mut w = world();
    w.nullifiers.insert([1; 32]);
    let b = of(vec![
        deposit(1, 3_000_000_000, &[op(1)], &[]),
        deposit(2, 3_000_000_000, &[op(1)], &[]),
        deposit(3, 3_000_000_000, &[op(1)], &[]),
    ]);
    let d = decide_with(&w, &b, |_| false).expect("decided");
    assert_eq!(d.applied, vec![false, true, false]);
    assert_eq!(d.prevouts(), vec![op(1)]);
}

/// `Yugen.BundleDecisionsMatchAskEveryCoin`: the pre-scan's narrowing never changes a
/// decision: deciding with a module asked about exactly the pre-scanned coins equals deciding
/// with one that answers for any coin.
#[test]
fn decisions_match_asking_every_coin() {
    let mut w = world();
    w.coins.insert(op(3), coin(1_000_000_000, 10, true));
    w.nullifiers.insert([4; 32]);
    let tracked = |p: &Outpoint| *p == op(2);
    let b = of(vec![
        deposit(1, 3_000_000_000, &[op(1)], &[]),
        deposit(2, 2_000_000_000, &[op(2)], &[]),
        deposit(3, 1_000_000_000, &[op(3)], &[]),
        deposit(4, 3_000_000_000, &[op(1)], &[]),
        deposit(5, 3_000_000_000, &[op(9)], &[]),
        plain(6),
    ]);
    let d = decide_with(&w, &b, tracked).expect("decided");
    // By hand, asking about every coin: S2 coinbase, S1, S2 missing.
    assert_eq!(d.applied, vec![true, false, false, false, false, true]);
    assert_eq!(*w.asked.borrow(), vec![vec![op(1), op(2)]]);
}

/// A deposit's coins balance its amount and change exactly, and must be P2PKH or `TX_PQPKH`.
#[test]
fn deposit_coins_balance_and_have_template_scripts() {
    let mut w = world();
    let reason = |w: &World, b: &Bundle| match decide_with(w, b, |_| false) {
        Err(DecideError::Rejected(r)) => r.reason,
        other => panic!("refused: {other:?}"),
    };
    // 3 YEC in, 2 deposited and 0.5 change out.
    let short = of(vec![deposit(
        1,
        2_000_000_000,
        &[op(1)],
        &[(500_000_000, &P2PKH)],
    )]);
    assert_eq!(reason(&w, &short), "bad-yugen-bundle-deposit-balance");
    // 3 + 2 YEC in, 4 deposited and 1 change out.
    let balanced = of(vec![deposit(
        1,
        4_000_000_000,
        &[op(1), op(2)],
        &[(1_000_000_000, &P2PKH)],
    )]);
    let d = decide_with(&w, &balanced, |_| false).expect("balanced");
    assert_eq!(d.applied, vec![true]);
    assert_eq!(d.prevouts(), vec![op(1), op(2)]);
    // Created 1 YEC, spent 5.
    assert_eq!(d.transparent_delta, 1_000_000_000 - 5_000_000_000);
    w.coins.get_mut(&op(1)).expect("coin").script = vec![0xa9, 0x14];
    assert_eq!(reason(&w, &balanced), "bad-yugen-bundle-deposit-coin");
}

/// `bundle_rules.json` `connect` (spec 0.6.0 §15.6): the applied mask, the fees and the coins
/// moved. A coin `spendable_from` after the block is modelled as created in the block (an S2
/// skip either way). The turnstile and `none-applied` are the pool transition's (checked here as it
/// applies them), the deposit signature check comes after the decisions.
#[test]
fn bundle_rules_connect_vectors() {
    let (mut replayed, mut b0) = (0, 0);
    for x in vectors("bundle_rules.json") {
        if x["kind"] != "connect" {
            continue;
        }
        let name = x["name"].as_str().expect("name");
        let pool = &x["pool"];
        if pool["paused"] == true || pool["frozen"] == true || pool["bundle_halt"] == true {
            b0 += 1;
            continue;
        }
        let h = u32::try_from(num(&x["env"]["h"])).expect("h");
        let mut w = World {
            balance: i64::try_from(num(&pool["balance"])).expect("balance"),
            ..Default::default()
        };
        for nf in pool["nullifiers"].as_array().expect("nfs") {
            w.nullifiers.insert(b32(nf));
        }
        for u in pool["utxos"].as_array().expect("utxos") {
            let from = num(&u["spendable_from"]);
            // The coin's stored height when the vector gives one (a coin of this block is a skip).
            let height = if u["height"].is_null() {
                if from <= u64::from(h) {
                    0
                } else {
                    h
                }
            } else {
                u32::try_from(num(&u["height"])).expect("a height")
            };
            w.coins.insert(
                Outpoint {
                    txid: b32(&u["txid"]),
                    index: u32::try_from(num(&u["index"])).expect("index"),
                },
                {
                    // `coinbase` and `deposit_ok: false` (a coin of another kind, SPEC-235) as stored.
                    let mut c = coin(num(&u["value"]), height, u["coinbase"] == true);
                    if u["deposit_ok"] == false {
                        c.script = P2SH.to_vec();
                    }
                    c
                },
            );
        }
        let mut sig_ok = Vec::new();
        let records: Vec<Record> = x["bundle"]["transfers"]
            .as_array()
            .expect("transfers")
            .iter()
            .map(|t| {
                let fee_class =
                    u8::try_from((num(&t["class_fee"]) / 100_000).trailing_zeros()).expect("class");
                let (vin, vout_) = (num(&t["vb_in"]), num(&t["vb_out"]));
                let vb = i64::try_from(vout_).expect("v") - i64::try_from(vin).expect("v");
                let outs: Vec<(u64, &[u8])> = t["vout"]
                    .as_array()
                    .expect("vout")
                    .iter()
                    .map(|v| (num(v), &P2PKH[..]))
                    .collect();
                let ins: Vec<DepositInput> = t["vin"]
                    .as_array()
                    .expect("vin")
                    .iter()
                    .map(|i| DepositInput {
                        prevout: Outpoint {
                            txid: b32(&i["txid"]),
                            index: u32::try_from(num(&i["index"])).expect("index"),
                        },
                        script_sig: Vec::new(),
                    })
                    .collect();
                sig_ok.push(
                    t["vin"]
                        .as_array()
                        .expect("vin")
                        .iter()
                        .all(|i| i["sig_ok"] != false),
                );
                let mut tr = transfer(0, vb, fee_class);
                tr.nf = [b32(&t["nf_1"]), b32(&t["nf_2"])];
                assert_eq!(tr.fee(), num(&t["fee"]), "{name}");
                Record {
                    transfer: tr,
                    vout: (vb != 0).then(|| vout(&outs)),
                    vin: ins,
                }
            })
            .collect();
        let b = of(records);
        let cap = i64::try_from(num(&x["env"]["cap"])).expect("cap");
        let got = bundle::decide(&b, h, cap, &w, &w, &no_module_outputs, &unlocked, |a| {
            ModuleAnswer::Known(vec![false; a.len()])
        })
        .map_err(|e| format!("{e:?}"))
        .and_then(|d| {
            // The pool transition: the turnstile per applied transfer, then none-applied.
            let mut balance = w.balance;
            for (i, r) in b.records.iter().enumerate() {
                if !d.applied[i] {
                    continue;
                }
                balance -= bundle::transparent_delta(&r.transfer).expect("in range");
                if balance < 0 {
                    return Err(format!("Turnstile({i})"));
                }
            }
            if d.none_applied() {
                return Err("NoneApplied".into());
            }
            for (i, ok) in sig_ok.iter().enumerate() {
                if d.applied[i] && !ok {
                    return Err(format!("Signature({i})"));
                }
            }
            Ok((d, balance))
        });
        let r = &x["result"];
        if let Some(invalid) = r["invalid"].as_str() {
            let err = got.expect_err(name);
            let same = match invalid {
                "NoneApplied" | "Turnstile(1)" | "Signature(1)" => err == invalid,
                "DepositBalance(0)" => err.contains("bad-yugen-bundle-deposit-balance"),
                "DepositCoin(1)" => err.contains("bad-yugen-bundle-deposit-coin"),
                other => panic!("{name}: an unexpected refusal {other}"),
            };
            assert!(same, "{name}: {invalid} expected, got {err}");
        } else {
            let (d, balance) = got.unwrap_or_else(|e| panic!("{name}: {e}"));
            let verdicts = r["verdicts"].as_array().expect("verdicts");
            let applied: Vec<bool> = verdicts
                .iter()
                .map(|v| v.as_str().expect("v").starts_with("Applied"))
                .collect();
            assert_eq!(d.applied, applied, "{name}");
            let fees: u64 = b
                .records
                .iter()
                .zip(&d.applied)
                .filter(|(_, a)| **a)
                .map(|(r, _)| r.transfer.fee())
                .sum();
            assert_eq!(fees, num(&r["fees"]), "{name}");
            assert_eq!(
                balance,
                i64::try_from(num(&r["pool_after"]["balance"])).expect("b")
            );
            let spent: Vec<Outpoint> = r["undo"]["spent"]
                .as_array()
                .expect("spent")
                .iter()
                .map(|s| Outpoint {
                    txid: b32(&s[0]),
                    index: u32::try_from(num(&s[1])).expect("index"),
                })
                .collect();
            assert_eq!(d.prevouts(), spent, "{name}");
            let created = bundle::record_outputs(&b, &d.applied);
            let want_created = r["undo"]["created"].as_array().expect("created");
            assert_eq!(
                created.iter().filter(|o| o.is_some()).count(),
                want_created.len(),
                "{name}"
            );
            for c in want_created {
                let at = usize::try_from(num(&c[1])).expect("index");
                assert!(created[at].is_some(), "{name}: output {at} created");
            }
        }
        replayed += 1;
    }
    assert_eq!((replayed, b0), (32, 0));
}

/// `bundle_rules.json` `weight` (spec §16.2): the bounds this package adds, in ycashd's order
/// (a bundle proof's size, W3, W5), decide each recorded block whose answer is one of them.
/// The leaf bounds (`LeafBytes`, `LeafWeight`) are Y7's and W2 (`BlockBytes`) Y4's; recursion
/// claims are not on this rule set (ycashd refuses canary claims, `bad-yugen-canary-unsupported`).
#[test]
fn bundle_rules_weight_vectors() {
    let (mut decided, mut elsewhere) = (0, 0);
    for x in vectors("bundle_rules.json") {
        if x["kind"] != "weight" {
            continue;
        }
        let name = x["name"].as_str().expect("name");
        let want = x["result"].as_str().expect("result");
        let txs = x["txs"].as_array().expect("txs");
        let kind = |t: &serde_json::Value| t["kind"].as_str().expect("kind").to_owned();
        if matches!(want, "LeafBytes" | "LeafWeight" | "BlockBytes")
            || txs.iter().any(|t| kind(t) == "RecursionClaim")
        {
            elsewhere += 1;
            continue;
        }
        let proofs = |t: &serde_json::Value| -> Vec<u64> {
            t["proofs"]
                .as_array()
                .expect("proofs")
                .iter()
                .map(num)
                .collect()
        };
        let (mut block, mut sidecar, mut w5_weight, mut w5_bytes) = (num(&x["overhead"]), 0, 0, 0);
        let mut got = Ok(());
        for t in txs {
            let ps = proofs(t);
            let p: u64 = ps.iter().sum();
            if kind(t) == "Bundle" {
                if got.is_ok() && ps.iter().any(|p| *p > yugen_ref_proof_bytes_max()) {
                    got = Err("bad-yugen-proof-too-long");
                }
                sidecar += p;
                w5_weight += num(&t["bytes"]) + p;
                w5_bytes += num(&t["bytes"]);
                block += num(&t["bytes"]);
            } else {
                block += num(&t["bytes"]) + p;
            }
        }
        let got = got
            .and_then(|()| {
                weight::check_w3(weight::w3_weight(block, sidecar)).map_err(|r| r.reason)
            })
            .and_then(|()| weight::check_w5(w5_weight, w5_bytes, 0).map_err(|r| r.reason));
        let want = match want {
            "ok" => Ok(()),
            "BundleWeight" | "BundleBytes" => Err("bad-yugen-bundle-weight-w5"),
            "Weight" => Err("bad-yugen-block-weight"),
            "ProofSize" => Err("bad-yugen-proof-too-long"),
            other => panic!("{name}: an unexpected answer {other}"),
        };
        assert_eq!(got, want, "{name}");
        decided += 1;
    }
    assert_eq!((decided, elsewhere), (13, 7));
}

fn yugen_ref_proof_bytes_max() -> u64 {
    kogany_yugen::yugen_ref::params::PROOF_BYTES_MAX
}

/// `bundle_rules.json` kind `bundle-once` (yugen-spec 0.6.0 §15.6 rule B1b, SPEC-234; ycash6
/// `Yugen.BundleOnceVectors`): per bundle of the block, in block order, an earlier transaction
/// of the block or a transaction of the 95 blocks below with its txid refuses the block; the
/// refused bundle's index is the vector's.
#[test]
fn bundle_once_vectors() {
    let (mut ok, mut refused) = (0, 0);
    for x in vectors("bundle_rules.json") {
        if x["kind"] != "bundle-once" {
            continue;
        }
        let name = x["name"].as_str().expect("name");
        assert_eq!(num(&x["window"]), u64::from(bundle::BUNDLE_ONCE_WINDOW));
        let h = u32::try_from(num(&x["h"])).expect("h");
        let chain: Vec<(u32, Vec<[u8; 32]>)> = x["chain"]
            .as_array()
            .expect("chain")
            .iter()
            .map(|b| {
                let txids = b["txids"].as_array().expect("txids").iter().map(b32);
                (
                    u32::try_from(num(&b["height"])).expect("h"),
                    txids.collect(),
                )
            })
            .collect();
        let block: Vec<([u8; 32], bool)> = x["block"]
            .as_array()
            .expect("block")
            .iter()
            .map(|t| (b32(&t["txid"]), t["bundle"].as_bool().expect("bundle")))
            .collect();
        let mut got = None;
        for (i, (txid, is_bundle)) in block.iter().enumerate() {
            if !is_bundle {
                continue;
            }
            let earlier = block[..i].iter().any(|(id, _)| id == txid);
            let mined_at = |at: u32| {
                chain
                    .iter()
                    .any(|(height, txids)| *height == at && txids.contains(txid))
            };
            if let Err(r) = bundle::check_once(h, earlier, mined_at) {
                assert_eq!(r.misbehavior_score(), 100, "{name}");
                got = Some((r.reason, i));
                break;
            }
        }
        match x["result"].as_str().expect("result") {
            "ok" => {
                assert_eq!(got, None, "{name}");
                ok += 1;
            }
            want => {
                let index = usize::try_from(num(&x["index"])).expect("index");
                assert_eq!(got, Some((want, index)), "{name}");
                refused += 1;
            }
        }
    }
    assert_eq!((ok, refused), (8, 11));
}

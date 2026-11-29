//! Package Y3: the kind marker, the structural leaf rules and the envelope, with the Rust
//! counterparts of ycash6's gtests `Yugen.TransferVectors`, `Yugen.KindFromCommittedBytes`,
//! `Yugen.KindMarkerIsFirstByte`, `Yugen.KindOfSpecVectors`, `Yugen.LeafEnvelopeIsFixed` and
//! `Yugen.BundleEnvelopeIsFixed` (testdata/yugen/CHECKLIST.md). Bundle decoding and the bundle
//! rules are package Y8's (`bundle_rules.rs`).

use kogany_yugen::{
    envelope::{self, Envelope},
    kind::{is_bundle_encoding, kind, Kind, BUNDLE_VERSION},
    leaf::{self, Fields},
    params::{ANCHOR_WINDOW, LEAF_BYTES_RESERVE, LEAF_PROOF_MAX_A, LEAF_PROOF_MAX_B, LEAF_RESERVE},
    reject::Class,
    yugen_ref::transfer::{FIXED_LEN, FLAG_CANARY, FLAG_LEAFFEE, FLAG_VB},
};

fn vectors(name: &str) -> Vec<serde_json::Value> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/yugen");
    let text = std::fs::read_to_string(root.join(name)).expect("read vector file");
    let doc: serde_json::Value = serde_json::from_str(&text).expect("vector file is JSON");
    doc["vectors"].as_array().expect("vectors array").clone()
}

/// A leaf transfer of fee class 0, LEAFFEE set, at anchor height `ha` (ycash6's test leaf).
fn leaf_bytes(ha: u32, vb: bool) -> Vec<u8> {
    let mut b = vec![0u8; FIXED_LEN];
    b[1] = u8::try_from((ha / 16) & 0xff).expect("masked");
    let flags = FLAG_LEAFFEE | if vb { FLAG_VB } else { 0 };
    b[2..4].copy_from_slice(&flags.to_le_bytes());
    b[4] = 1;
    if vb {
        b.extend_from_slice(&50_000i64.to_le_bytes());
    }
    b
}

fn fields(transfer: &[u8], a: usize, b: usize) -> Fields<'_> {
    Fields {
        transfer,
        proof_a_len: a,
        proof_b_len: b,
        has_transparent: false,
        has_inputs: false,
        output_values: &[],
        serialized_size: transfer.len() + a + b + 100,
    }
}

#[test]
fn transfer_vectors_decode_or_refuse_as_the_reference() {
    let (mut accepted, mut refused) = (0, 0);
    for v in vectors("transfer.json") {
        let kind = v["kind"].as_str().expect("kind");
        if kind == "transfer-hash-binds-48" {
            continue;
        }
        let bytes = hex::decode(v["encoding"].as_str().expect("encoding")).expect("hex");
        let ours = leaf::decode_transfer(&bytes);
        let reference = kogany_yugen::yugen_ref::transfer::Transfer::decode(&bytes);
        assert_eq!(ours.is_ok(), reference.is_ok(), "{}", v["name"]);
        if kind == "decode-reject" {
            let reject = ours.expect_err("a decode-reject vector is refused");
            assert_eq!(reject.class, Class::Consensus { dos: 100 });
            assert!(reject.reason.starts_with("bad-yugen-transfer-"));
            refused += 1;
        } else {
            let t = ours.expect("an accepted vector decodes");
            if let Some(fee) = v.get("fee") {
                assert_eq!(t.fee().to_string(), fee.as_str().expect("fee is a string"));
            }
            accepted += 1;
        }
    }
    assert_eq!((accepted, refused), (13, 16));
}

#[test]
fn kind_marker_is_the_first_byte() {
    assert_eq!(BUNDLE_VERSION, 0x80);
    assert!(!is_bundle_encoding(&[]));
    for first in 0..=255u8 {
        let mut b = vec![0u8; FIXED_LEN];
        b[0] = first;
        assert_eq!(is_bundle_encoding(&b), first == 0x80, "first byte {first}");
    }
    assert!(
        is_bundle_encoding(&[0x80]),
        "truncated: still a bundle, refused as one"
    );
    for fee_class in 0..=3u8 {
        let mut b = leaf_bytes(64, false);
        b[0] = fee_class;
        assert_eq!(kind(&b), Kind::Leaf);
    }
}

#[test]
fn kind_of_spec_vectors() {
    let mut leaves = 0;
    for v in vectors("transfer.json") {
        let Some(encoding) = v.get("encoding").and_then(|e| e.as_str()) else {
            continue;
        };
        if v["kind"] == "decode-reject" {
            continue;
        }
        let bytes = hex::decode(encoding).expect("hex");
        if leaf::decode_transfer(&bytes).is_err() {
            continue;
        }
        assert!(!is_bundle_encoding(&bytes), "{}", v["name"]);
        leaves += 1;
    }
    let mut bundles = 0;
    for v in vectors("bundle.json") {
        if v["kind"] != "bundle" {
            continue;
        }
        let bytes = hex::decode(v["encoding"].as_str().expect("encoding")).expect("hex");
        assert!(is_bundle_encoding(&bytes), "{}", v["name"]);
        bundles += 1;
    }
    assert_eq!((leaves, bundles), (13, 18));
}

#[test]
fn kind_from_committed_bytes() {
    // A stripped leaf is still a leaf, refused with corruption possible.
    let leaf = leaf_bytes(48, false);
    assert_eq!(kind(&leaf), Kind::Leaf);
    assert!(leaf::check_structure(&fields(&leaf, 10, 10)).is_ok());
    let stripped = leaf::check_structure(&fields(&leaf, 0, 0)).expect_err("stripped");
    assert_eq!(stripped.reason, "bad-yugen-proof-missing");
    assert_eq!(stripped.class, Class::CorruptionPossible);
    assert_eq!(stripped.misbehavior_score(), 0);
    let half = leaf::check_structure(&fields(&leaf, 10, 0)).expect_err("one proof");
    assert_eq!(half.reason, "bad-yugen-proof-missing");
    // A bundle stays a bundle whatever its proof fields say: an honest one passes, a padded
    // one is refused with corruption possible (its proofs are sidecar data), a malformed one is
    // a verdict on its committed bytes (Y8).
    let bundle = vectors("bundle.json")
        .into_iter()
        .find(|x| x["kind"] == "bundle")
        .map(|x| hex::decode(x["encoding"].as_str().expect("hex")).expect("hex decodes"))
        .expect("a bundle vector");
    assert_eq!(kind(&bundle), Kind::Bundle);
    assert!(leaf::check_structure(&fields(&bundle, 0, 0)).is_ok());
    let padded = leaf::check_structure(&fields(&bundle, 1, 0)).expect_err("inline proofs");
    assert_eq!(padded.reason, "bad-yugen-bundle-inline-proofs");
    assert_eq!(padded.class, Class::CorruptionPossible);
    let mut malformed = vec![BUNDLE_VERSION];
    malformed.extend_from_slice(&[0u8; 40]);
    assert_eq!(kind(&malformed), Kind::Bundle);
    let refused = leaf::check_structure(&fields(&malformed, 0, 0)).expect_err("malformed");
    assert_eq!(refused.reason, "bad-yugen-bundle-encoding");
    assert_eq!(refused.misbehavior_score(), 100);
}

#[test]
fn leaf_structure_rules_in_ycashd_order() {
    let leaf = leaf_bytes(48, false);
    // LEAFFEE missing.
    let mut no_fee = leaf.clone();
    no_fee[2] = 0;
    assert_eq!(
        leaf::check_structure(&fields(&no_fee, 10, 10))
            .unwrap_err()
            .reason,
        "bad-yugen-leaf-without-leaffee"
    );
    // A canary claim (DoS 0 on this line).
    let mut canary = leaf.clone();
    canary[2..4].copy_from_slice(&(FLAG_LEAFFEE | FLAG_CANARY).to_le_bytes());
    let reject = leaf::check_structure(&fields(&canary, 10, 10)).unwrap_err();
    assert_eq!(reject.reason, "bad-yugen-canary-unsupported");
    assert_eq!(reject.class, Class::Consensus { dos: 0 });
    // A proof over its bound: corruption possible.
    let reject = leaf::check_structure(&fields(&leaf, LEAF_PROOF_MAX_A + 1, 10)).unwrap_err();
    assert_eq!(reject.reason, "bad-yugen-proof-too-long");
    assert_eq!(reject.class, Class::CorruptionPossible);
    // Committed bytes over LEAF_BYTES_RESERVE: a verdict.
    let mut f = fields(&leaf, 10, 10);
    f.serialized_size = LEAF_BYTES_RESERVE + 21;
    let reject = leaf::check_structure(&f).unwrap_err();
    assert_eq!(reject.reason, "bad-yugen-leaf-weight");
    assert_eq!(reject.class, Class::Consensus { dos: 100 });
    // The whole-leaf bound LEAF_RESERVE (corruption possible in ycashd) follows from the two
    // proof bounds and LEAF_BYTES_RESERVE with these parameters; the largest leaf passes.
    const { assert!(LEAF_PROOF_MAX_A + LEAF_PROOF_MAX_B + LEAF_BYTES_RESERVE <= LEAF_RESERVE) };
    let mut f = fields(&leaf, LEAF_PROOF_MAX_A, LEAF_PROOF_MAX_B);
    f.serialized_size = LEAF_PROOF_MAX_A + LEAF_PROOF_MAX_B + LEAF_BYTES_RESERVE;
    assert!(leaf::check_structure(&f).is_ok());
}

fn honest_envelope(ha: u32) -> Envelope {
    Envelope {
        has_inputs: false,
        has_outputs: false,
        has_shielded_parts: false,
        lock_time: 0,
        expiry_height: ha + ANCHOR_WINDOW,
    }
}

#[test]
fn leaf_envelope_is_fixed() {
    // ycash6: Vault at 16, Yugen at 32, a block at 70, the anchor slot 4 resolves to 64.
    let (act, h, ha) = (32, 70, 64);
    let reason = |t: &[u8], e: &Envelope| envelope::check(t, e, h, act).err().map(|r| r.reason);
    let honest = leaf_bytes(ha, false);
    assert_eq!(reason(&honest, &honest_envelope(ha)), None);
    let mut e = honest_envelope(ha);
    e.has_outputs = true;
    assert_eq!(
        reason(&honest, &e),
        Some("bad-yugen-leaf-transparent-without-vb")
    );
    let mut e = honest_envelope(ha);
    e.has_inputs = true;
    assert_eq!(
        reason(&honest, &e),
        Some("bad-yugen-leaf-transparent-without-vb")
    );
    let mut e = honest_envelope(ha);
    e.lock_time = 1;
    assert_eq!(reason(&honest, &e), Some("bad-yugen-leaf-locktime"));
    let mut e = honest_envelope(ha);
    e.expiry_height = ha + ANCHOR_WINDOW + 1;
    assert_eq!(reason(&honest, &e), Some("bad-yugen-leaf-expiry"));
    let mut e = honest_envelope(ha);
    e.has_shielded_parts = true;
    assert_eq!(reason(&honest, &e), Some("bad-yugen-tx-shielded-parts"));
    // A withdrawal carries the outputs its transfer hash binds; its envelope is still fixed.
    let withdrawal = leaf_bytes(ha, true);
    let mut e = honest_envelope(ha);
    e.has_outputs = true;
    assert_eq!(reason(&withdrawal, &e), None);
    e.expiry_height = 0;
    assert_eq!(reason(&withdrawal, &e), Some("bad-yugen-leaf-expiry"));
}

#[test]
fn bundle_envelope_is_fixed() {
    // The first anchor entry's slot is the bundle's third byte; at h = act + 1 the anchor is act.
    let act = 4096;
    let h = act + 1;
    let mut bundle = vec![
        BUNDLE_VERSION,
        1,
        u8::try_from((act / 16) & 0xff).expect("masked"),
    ];
    bundle.extend_from_slice(&[0u8; 64]);
    let reason = |e: &Envelope| envelope::check(&bundle, e, h, act).err().map(|r| r.reason);
    let mut e = honest_envelope(act);
    assert_eq!(reason(&e), None);
    e.lock_time = 1;
    assert_eq!(reason(&e), Some("bad-yugen-bundle-locktime"));
    e.lock_time = 0;
    e.expiry_height = 0;
    assert_eq!(reason(&e), Some("bad-yugen-bundle-expiry"));
    e.expiry_height = act + ANCHOR_WINDOW + 1;
    assert_eq!(reason(&e), Some("bad-yugen-bundle-expiry"));
}

#[test]
fn anchors_resolve_as_ycashd() {
    // Below activation and off the window there is no anchor.
    assert_eq!(envelope::resolve_anchor(4, 70, 32), Some(64));
    assert_eq!(envelope::resolve_anchor(2, 70, 32), Some(32));
    assert_eq!(envelope::resolve_anchor(1, 70, 32), None);
    assert_eq!(envelope::resolve_anchor(0, 0, 0), None);
    // 96 blocks back is still inside the window, 97 is not.
    assert_eq!(envelope::resolve_anchor(0, 96, 0), Some(0));
    assert_eq!(envelope::resolve_anchor(0, 97, 0), None);
}

#[test]
fn value_balance_and_fee_stay_within_max_money() {
    // Review L-3: |vb| + fee <= MAX_MONEY, so no value sum can overflow.
    let with_vb = |vb: i64| {
        let mut b = leaf_bytes(48, true);
        let at = b.len() - 8;
        b[at..].copy_from_slice(&vb.to_le_bytes());
        b
    };
    let fee = 100_000 + 155_600; // fee class 0 plus LEAF_PROOF_FEE
    let max = kogany_yugen::params::MAX_MONEY;
    for (vb, ok) in [
        (max - fee, true),
        (max - fee + 1, false),
        (-(max - fee), true),
        (-(max - fee) - 1, false),
    ] {
        let bytes = with_vb(vb);
        // A withdrawal pays out exactly its value balance (§7.9 rule 1b, SPEC-219).
        let paid = [vb];
        let mut f = fields(&bytes, 10, 10);
        if vb > 0 {
            f.output_values = &paid;
        }
        let result = leaf::check_structure(&f);
        assert_eq!(result.is_ok(), ok, "vb {vb}");
        if !ok {
            assert_eq!(result.unwrap_err().reason, "bad-yugen-vb-range");
        }
    }
}

/// §7.9 rule 1b (SPEC-219, the lead architect 2026-11-29; ycash6 `fix/k1-withdrawal-class`
/// `CheckLeafTransferStructure`): a leaf withdrawal has no transparent input and its outputs sum
/// to exactly its value balance; a verdict (the fields are in the txid), checked after W4.
#[test]
fn leaf_withdrawal_outputs_sum_to_its_value_balance() {
    let withdrawal = leaf_bytes(48, true); // vb = +50,000
    let reason = |has_inputs: bool, outputs: &[i64]| {
        let mut f = fields(&withdrawal, 10, 10);
        f.has_inputs = has_inputs;
        f.has_transparent = has_inputs || !outputs.is_empty();
        f.output_values = outputs;
        leaf::check_structure(&f).err().map(|r| (r.reason, r.class))
    };
    let verdict = Class::Consensus { dos: 100 };
    assert_eq!(reason(false, &[50_000]), None);
    assert_eq!(reason(false, &[20_000, 30_000]), None);
    assert_eq!(reason(false, &[20_000, 30_000, 0]), None);
    assert_eq!(
        reason(true, &[50_000]),
        Some(("bad-yugen-leaf-withdrawal-inputs", verdict))
    );
    for outputs in [&[][..], &[49_999], &[50_001], &[25_000, 25_001]] {
        assert_eq!(
            reason(false, outputs),
            Some(("bad-yugen-leaf-withdrawal-outputs", verdict)),
            "{outputs:?}"
        );
    }
    // Every value and every partial sum within MoneyRange.
    let max = kogany_yugen::params::MAX_MONEY;
    assert_eq!(
        reason(false, &[max, max, 50_000 - 2 * max]),
        Some(("bad-yugen-leaf-withdrawal-outputs", verdict))
    );
    assert_eq!(
        reason(false, &[-1, 50_001]),
        Some(("bad-yugen-leaf-withdrawal-outputs", verdict))
    );
    // A deposit and a plain transfer are not withdrawals: no constraint here.
    let plain = leaf_bytes(48, false);
    let mut f = fields(&plain, 10, 10);
    f.output_values = &[7];
    assert!(leaf::check_structure(&f).is_ok());
    // W4 first: committed bytes over the reserve are reported before rule 1b.
    let mut f = fields(&withdrawal, 10, 10);
    f.serialized_size = LEAF_BYTES_RESERVE + 21;
    assert_eq!(
        leaf::check_structure(&f).unwrap_err().reason,
        "bad-yugen-leaf-weight"
    );
}

/// ycash6 `Yugen.LeafWeightClass`: a withdrawal whose committed bytes exceed
/// `LEAF_BYTES_RESERVE` is a verdict; both proofs at their limits with committed bytes within
/// the reserve are within W4.
#[test]
fn leaf_weight_class() {
    let withdrawal = leaf_bytes(48, true);
    let paid = [50_000];
    let mut committed = fields(&withdrawal, 100, 100);
    committed.has_transparent = true;
    committed.output_values = &paid;
    committed.serialized_size = 200 + LEAF_BYTES_RESERVE + 1;
    let reject = leaf::check_structure(&committed).unwrap_err();
    assert_eq!(reject.reason, "bad-yugen-leaf-weight");
    assert_eq!(reject.class, Class::Consensus { dos: 100 });
    let mut proofs = fields(&withdrawal, LEAF_PROOF_MAX_A, LEAF_PROOF_MAX_B);
    proofs.has_transparent = true;
    proofs.output_values = &paid;
    proofs.serialized_size = LEAF_PROOF_MAX_A + LEAF_PROOF_MAX_B + LEAF_BYTES_RESERVE - 2000;
    assert!(leaf::check_structure(&proofs).is_ok());
}

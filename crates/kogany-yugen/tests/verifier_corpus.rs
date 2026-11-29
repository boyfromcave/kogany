//! The YV verifier corpus (plan Y5 acceptance): every request ycashd writes to
//! `yugen-leafverify` in `testdata/yugen-yv/verifier.json` (ycash6 `YugenVectors.Export`,
//! consumed unmodified) gets the helper's exit, outcome, first output line and `proofs_bound`
//! from kogany's linked verifiers, through the helper's JSON form and through the typed inputs
//! koganyd uses.

use std::time::Duration;

use kogany_yugen::cache::{Config, Context, Verifiers};
use kogany_yugen::verify::bundle::{self, BundleInput};
use kogany_yugen::verify::leaf::{self, LeafInput};
use kogany_yugen::verify::root::RootConfig;
use kogany_yugen::verify::Outcome;
use kogany_yugen::yugen_ref;
use serde_json::Value;
use sha2::{Digest, Sha256};

fn dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/yugen-yv")
}

fn corpus() -> Value {
    let text = std::fs::read(dir().join("verifier.json")).expect("read verifier.json");
    serde_json::from_slice(&text).expect("verifier.json is JSON")
}

fn no_root() -> RootConfig {
    RootConfig {
        program: "/nonexistent/koganyd".into(),
        prefix_args: vec![],
        plan: None,
    }
}

const T: Duration = Duration::from_secs(60);

#[test]
fn the_vector_files_match_ycash6s_checksums() {
    let sums = std::fs::read_to_string(dir().join("SHA256SUMS")).expect("read SHA256SUMS");
    let mut n = 0;
    for line in sums.lines().filter(|l| !l.trim().is_empty()) {
        let (sha, name) = line.split_once("  ").expect("sha  name");
        let bytes = std::fs::read(dir().join(name)).expect("read vector file");
        assert_eq!(hex::encode(Sha256::digest(&bytes)), sha, "{name}");
        n += 1;
    }
    assert_eq!(n, 3);
}

/// The helper's first output line for an outcome.
fn leaf_line(o: &Outcome<()>) -> String {
    match o {
        Outcome::Accept(()) => "ACCEPT".into(),
        Outcome::Reject(r) => format!("REJECT {}", r.reason),
        Outcome::Failure(f) => f.reason.clone(),
    }
}

/// Compares a bundle outcome with the helper's line (JSON documents compared as values).
fn bundle_matches(o: &Outcome<bundle::BundleAccept>, line: &str, name: &str) {
    match o {
        Outcome::Accept(a) => {
            let want: Value = serde_json::from_str(line.strip_prefix("ACCEPT ").expect(name))
                .expect("ACCEPT document");
            assert_eq!(a.to_json(), want, "{name}");
        }
        Outcome::Reject(r) => {
            let want: Value = serde_json::from_str(line.strip_prefix("REJECT ").expect(name))
                .expect("REJECT document");
            let got = serde_json::json!({"proofs_bound": r.proofs_bound, "reason": r.reason});
            assert_eq!(got, want, "{name}");
        }
        Outcome::Failure(f) => assert_eq!(f.reason, line, "{name}"),
    }
}

fn h<const L: usize>(v: &Value, k: &str) -> Option<[u8; L]> {
    hex::decode(v.get(k)?.as_str()?).ok()?.try_into().ok()
}

fn b(v: &Value, k: &str) -> Option<Vec<u8>> {
    hex::decode(v.get(k)?.as_str()?).ok()
}

/// The typed input of a well-formed leaf request (`None` for the requests with a missing or
/// badly encoded field, which only the JSON form can carry).
fn leaf_input(r: &Value) -> Option<LeafInput> {
    Some(LeafInput {
        transfer: b(r, "transfer")?,
        branch_id: u32::try_from(r.get("branch_id")?.as_u64()?).ok()?,
        network: u8::try_from(r.get("network")?.as_u64()?).ok()?,
        anchor_height: u32::try_from(r.get("anchor_height")?.as_u64()?).ok()?,
        anchor_root: h(r, "anchor_root")?,
        anchor_block_hash: h(r, "anchor_block_hash")?,
        reg_root: h(r, "reg_root")?,
        vout: b(r, "vout")?,
        auth_mode: r.get("auth_mode").and_then(Value::as_u64).unwrap_or(0),
        proof_a: b(r, "proof_a")?,
        proof_b: b(r, "proof_b")?,
    })
}

fn bundle_input(r: &Value) -> Option<BundleInput> {
    Some(BundleInput {
        bundle: b(r, "bundle")?,
        height: u32::try_from(r.get("height")?.as_u64()?).ok()?,
        branch_id: u32::try_from(r.get("branch_id")?.as_u64()?).ok()?,
        network: u8::try_from(r.get("network")?.as_u64()?).ok()?,
        activation: u32::try_from(r.get("activation")?.as_u64()?).ok()?,
        mode: u8::try_from(r.get("mode").and_then(Value::as_u64).unwrap_or(0)).ok()?,
        proof_a: b(r, "proof_a")?,
        proof_b: b(r, "proof_b")?,
        check_proofs: r
            .get("check_proofs")
            .and_then(Value::as_bool)
            .unwrap_or(true),
        stub: r.get("stub").and_then(Value::as_bool) == Some(true),
        applied: r
            .get("applied")
            .and_then(Value::as_array)
            .map(|a| a.iter().map(|x| x.as_bool().unwrap_or(false)).collect()),
    })
}

#[test]
fn every_verifier_case_gets_the_helpers_verdict() {
    let c = corpus();
    assert_eq!(c["format"], "yugen-vectors/verifier/1");
    let cases = c["cases"].as_array().expect("cases");
    assert_eq!(
        cases.len(),
        22,
        "the YV corpus at ycash6 83936376f has 22 requests"
    );
    let verifiers = Verifiers::new(Config::new(no_root()));
    let (mut typed_leaf, mut typed_bundle) = (0, 0);
    for case in cases {
        let name = case["name"].as_str().expect("name");
        let exit = case["exit"].as_i64().expect("exit");
        let word = case["outcome"].as_str().expect("outcome");
        let line = case["output"].as_str().expect("output");
        let request = case["request"].as_str().expect("request");
        match case["command"].as_str().expect("command") {
            "regroot" => {
                let root = yugen_ref::registry::Registry::default().root();
                assert_eq!((0, hex::encode(root).as_str()), (exit, line), "{name}");
            }
            "root" => {
                // The helper's `root`: cm* at leaf 0, then one commitment a line (the
                // incremental frontier that replaces it is Y6's).
                let mut tree = yugen_ref::tree::Tree::new();
                tree.append(&yugen_ref::tree::canary_nullifier().1);
                for l in request.lines().map(str::trim).filter(|l| !l.is_empty()) {
                    let cm: [u8; 48] = hex::decode(l).expect("hex").try_into().expect("48");
                    tree.append(&cm);
                }
                let got = format!("{} {}", tree.len(), hex::encode(tree.root()));
                assert_eq!((0, got.as_str()), (exit, line), "{name}");
            }
            "verify" => {
                let req: Value = serde_json::from_str(request).expect("request JSON");
                let o = leaf::verify_request(&req);
                assert_eq!(
                    (i64::from(o.exit_code()), o.word(), leaf_line(&o).as_str()),
                    (exit, word, line),
                    "{name}"
                );
                if let Some(input) = leaf_input(&req) {
                    assert_eq!(verifiers.verify_leaf(&input), o, "{name}: typed input");
                    typed_leaf += 1;
                }
            }
            "bundle" => {
                let req: Value = serde_json::from_str(request).expect("request JSON");
                let o = bundle::verify_request(&req, &no_root(), T);
                assert_eq!((i64::from(o.exit_code()), o.word()), (exit, word), "{name}");
                bundle_matches(&o, line, name);
                if let Outcome::Reject(r) = &o {
                    assert_eq!(
                        Some(r.proofs_bound),
                        case["proofs_bound"].as_bool(),
                        "{name}"
                    );
                }
                if let Some(input) = bundle_input(&req) {
                    let typed = verifiers.verify_bundle(&input, Context::Block);
                    assert_eq!(typed, o, "{name}: typed input");
                    // Asked again (the block after the mempool): the same answer.
                    assert_eq!(
                        verifiers.verify_bundle(&input, Context::Mempool),
                        o,
                        "{name}"
                    );
                    typed_bundle += 1;
                }
            }
            other => panic!("{name}: unknown command {other}"),
        }
    }
    assert!(
        typed_leaf >= 6 && typed_bundle >= 8,
        "{typed_leaf} {typed_bundle}"
    );
    // Only accepts are cached: three stub bundles accepted (and one second pass); no leaf
    // accept is in the CI corpus.
    let (leaves, bundles) = verifiers.cached();
    assert_eq!(leaves, 0);
    assert!(bundles >= 3, "{bundles}");
}

#[test]
fn stub_proofs_are_judged_on_regtest_only() {
    let c = corpus();
    let case = c["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .find(|c| c["name"] == "bundle-stub-accept")
        .expect("bundle-stub-accept");
    let req: Value =
        serde_json::from_str(case["request"].as_str().expect("request")).expect("JSON");
    let mut input = bundle_input(&req).expect("typed");
    assert!(input.stub && input.network == 2);
    assert!(matches!(
        bundle::verify(&input, &no_root(), T),
        Outcome::Accept(_)
    ));
    for network in [0u8, 1] {
        input.network = network;
        match bundle::verify(&input, &no_root(), T) {
            Outcome::Failure(f) => assert!(f.reason.starts_with("FAIL stub"), "{f:?}"),
            o => panic!("network {network}: {o:?}"),
        }
    }
}

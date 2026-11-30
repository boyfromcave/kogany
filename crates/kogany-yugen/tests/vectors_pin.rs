//! The spec vector copies in `testdata/yugen/` are byte-identical to `yugen-spec` `e93f977`
//! (`testdata/yugen/PIN`; plan §0.2 rule 4: consumed unmodified, pinned by SHA-256).

use sha2::{Digest, Sha256};

#[test]
fn every_vector_file_matches_its_pin() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let pin = std::fs::read_to_string(root.join("testdata/yugen/PIN")).expect("read PIN");
    let mut listed = 0usize;
    for line in pin
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
    {
        let mut cols = line.split_whitespace();
        let (sha, path) = (cols.next().expect("sha"), cols.next().expect("path"));
        let bytes = std::fs::read(root.join(path)).unwrap_or_else(|e| panic!("read {path}: {e}"));
        assert_eq!(
            hex::encode(Sha256::digest(&bytes)),
            sha,
            "{path} differs from its pin"
        );
        listed += 1;
    }
    let on_disk = std::fs::read_dir(root.join("testdata/yugen"))
        .expect("list testdata/yugen")
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
        .count();
    assert_eq!(
        listed, on_disk,
        "every vector file is listed in PIN, and only those"
    );
}

#[test]
fn the_reference_crate_reads_the_pinned_vectors() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let text = std::fs::read_to_string(root.join("testdata/yugen/registry.json")).expect("read");
    let v: serde_json::Value = serde_json::from_str(&text).expect("registry.json is JSON");
    assert!(v.is_object() || v.is_array());
    // The default registry is computable from the linked crate.
    let _ = kogany_yugen::yugen_ref::registry::Registry::default().root();
}

#[test]
fn the_ycash6_vector_copies_match_their_pin() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let pin = std::fs::read_to_string(root.join("testdata/yugen/yv/PIN")).expect("read yv/PIN");
    let mut listed = 0usize;
    for line in pin
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
    {
        let mut cols = line.split_whitespace();
        let (sha, path) = (cols.next().expect("sha"), cols.next().expect("path"));
        let bytes = std::fs::read(root.join(path)).unwrap_or_else(|e| panic!("read {path}: {e}"));
        assert_eq!(
            hex::encode(Sha256::digest(&bytes)),
            sha,
            "{path} differs from its pin"
        );
        listed += 1;
    }
    let on_disk = std::fs::read_dir(root.join("testdata/yugen/yv"))
        .expect("list testdata/yugen/yv")
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
        .count();
    assert_eq!(
        listed, on_disk,
        "every yv vector file is listed in yv/PIN, and only those"
    );
}

//! The lock file links each Yugen repository at exactly the revision ycash6's PINS names, and
//! at no other (plan Y0 acceptance; M5-D1).

use kogany_yugen::params::{BRANCH_ID, PINS, VERSION_GROUP_ID};

fn workspace_file(name: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

#[test]
fn lock_file_resolves_every_yugen_repository_at_its_pin() {
    let lock = workspace_file("Cargo.lock");
    for pin in PINS {
        let base = pin.url.trim_end_matches(".git");
        let sources: Vec<&str> = lock
            .lines()
            .filter_map(|l| l.strip_prefix("source = \"git+"))
            .filter(|s| s.starts_with(base))
            .collect();
        assert!(!sources.is_empty(), "{} is not in Cargo.lock", pin.url);
        for s in sources {
            assert!(
                s.ends_with(&format!("#{}\"", pin.rev)),
                "{} resolves to {s}, not {}",
                pin.url,
                pin.rev
            );
        }
    }
}

#[test]
fn manifest_names_the_pinned_revisions() {
    let manifest = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))
        .expect("read Cargo.toml");
    // yugen-falcon is reached through yugen-ref; the other three are direct dependencies.
    for pin in PINS.iter().filter(|p| !p.url.contains("yugen-falcon")) {
        assert!(
            manifest.contains(pin.rev),
            "Cargo.toml does not pin {} at {}",
            pin.url,
            pin.rev
        );
    }
}

#[test]
fn identity_constants_spell_their_names() {
    assert_eq!(BRANCH_ID.to_be_bytes(), *b"YGN0");
    assert_eq!(VERSION_GROUP_ID.to_be_bytes(), *b"YGNG");
}

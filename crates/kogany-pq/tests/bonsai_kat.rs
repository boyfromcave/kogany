//! Bonsai, the primitive (ycash6 `src/test/pq_bonsai_tests.cpp`, verify side):
//!
//! - `testdata/yellowback/pq_bonsai_kat.json`, the library's own known answers, each under its
//!   own context;
//! - the keys and signatures of `testdata/yellowback/pq_bonsai_vectors.json` under `YcashT`.
//!
//! Key setup and signing are not replayed: the node has no signer.

mod common;

use common::{arr, flip, hx, int, load_pinned, msg32};
use kogany_pq::bonsai::{self, verify_with_context, CONTEXT, PUBKEY_SIZE, SCHEME, SIG_SIZE};
use serde_json::Value;

const ZCASH_CONTEXT: &[u8] = b"ZcashT";

/// The pushes of a script: each data push's bytes, each `OP_1` to `OP_16` as its one byte.
fn pushes(script: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < script.len() {
        let op = script[at];
        at += 1;
        let len = match op {
            0x01..=0x4b => usize::from(op),
            0x4c => {
                at += 1;
                usize::from(script[at - 1])
            }
            0x4d => {
                at += 2;
                usize::from(u16::from_le_bytes([script[at - 2], script[at - 1]]))
            }
            0x51..=0x60 => {
                out.push(vec![op - 0x50]);
                continue;
            }
            _ => panic!("opcode {op:#04x} in a scriptSig"),
        };
        out.push(script[at..at + len].to_vec());
        at += len;
    }
    out
}

/// Key and signature of a scriptSig in the Bonsai form: 16 chunks, `OP_16`, the key, `OP_1`.
/// The hash type is cut off.
fn split(script_sig: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let items = pushes(script_sig);
    assert_eq!(items.len(), 19);
    assert_eq!((&items[16][..], &items[18][..]), (&[16u8][..], &[1u8][..]));
    let mut sig = items[..16].concat();
    assert_eq!(sig.len(), SIG_SIZE + 1);
    sig.pop();
    (items[17].clone(), sig)
}

fn spend<'a>(doc: &'a Value, name: &str) -> &'a Value {
    arr(doc, "spends")
        .iter()
        .find(|row| row["name"] == name)
        .unwrap_or_else(|| panic!("no spend {name}"))
}

/// Key, signature and digest of the spend `name`.
fn parts(doc: &Value, name: &str) -> (Vec<u8>, Vec<u8>, [u8; 32]) {
    let row = spend(doc, name);
    let (pk, sig) = split(&hx(row, "scriptSig"));
    (pk, sig, msg32(&hx(row, "digest")))
}

/// Every case of the library's file has its verdict under its own context.
#[test]
fn library_known_answers() {
    let doc = load_pinned("pq_bonsai_kat.json");
    assert_eq!(doc["scheme"], "ZPQ-B2SB-160");
    assert_eq!(int(&doc, "public_key_bytes"), 40);
    assert_eq!(int(&doc, "signature_bytes"), 7812);
    let cases = arr(&doc, "cases");
    assert_eq!(cases.len(), 36);

    let (mut accepted, mut honest, mut custody) = (0, 0, 0);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let (pk, msg, ctx, sig) = (
            hx(case, "public_key"),
            hx(case, "message"),
            hx(case, "context"),
            hx(case, "signature"),
        );
        let valid = case["valid"].as_bool().unwrap();
        assert_eq!(verify_with_context(&pk, &msg, &ctx, &sig), valid, "{name}");
        accepted += usize::from(valid);

        let canonical = zpq_blake2_160::is_canonical(&pk, &msg, &ctx, &sig);
        if case.get("secret").is_none() {
            // The only accepted case without a key is the one no honest signer makes.
            assert!(!valid || name == "second-counter-in-layer-0", "{name}");
            assert!(!canonical, "{name}");
            continue;
        }
        assert!(valid && canonical, "{name}");
        honest += 1;
        match case["mode"].as_str().unwrap() {
            "custody" => custody += 1,
            "regular" => {}
            mode => panic!("{name}: mode {mode}"),
        }
        // The key is its 20-byte public seed and a 20-byte root.
        assert_eq!(pk.len(), PUBKEY_SIZE, "{name}");
        assert_eq!(pk[..20], hx(case, "pk_seed"), "{name}");
    }
    assert_eq!((accepted, honest, custody), (11, 10, 3));
}

/// The node's verifier signs under `YcashT`: no known answer, whose contexts are others, passes
/// it, the two made under Zcash's `ZcashT` included.
#[test]
fn no_known_answer_is_under_the_ycash_context() {
    let doc = load_pinned("pq_bonsai_kat.json");
    let (mut digests, mut zcash) = (0, 0);
    for case in arr(&doc, "cases") {
        let name = case["name"].as_str().unwrap();
        let (pk, msg, ctx, sig) = (
            hx(case, "public_key"),
            hx(case, "message"),
            hx(case, "context"),
            hx(case, "signature"),
        );
        assert_ne!(ctx, CONTEXT, "{name}");
        let Ok(digest) = <[u8; 32]>::try_from(msg.as_slice()) else {
            continue;
        };
        digests += 1;
        assert!(!bonsai::verify(&pk, &digest, &sig), "{name}");
        assert!(
            !kogany_pq::verify_plain(SCHEME, &pk, &digest, &sig),
            "{name}"
        );
        if ctx == ZCASH_CONTEXT {
            assert!(case["valid"].as_bool().unwrap(), "{name}");
            zcash += 1;
        }
    }
    assert_eq!((digests, zcash), (29, 2));
}

/// `keys[]`: the key hash commits scheme 3, and the script is the `TX_PQPKH` of that hash.
#[test]
fn vector_keys_hash_under_scheme_3() {
    let doc = load_pinned("pq_bonsai_vectors.json");
    assert_eq!(doc["format"], "ycash-pq-bonsai-vectors-1");
    assert_eq!(int(&doc, "scheme"), u64::from(SCHEME));
    assert_eq!(hx(&doc, "context"), CONTEXT);
    let keys = arr(&doc, "keys");
    assert_eq!(keys.len(), 6);
    let (mut regular, mut custody) = (0, 0);
    for key in keys {
        let name = key["name"].as_str().unwrap();
        let (pk, seed) = (hx(key, "pk"), hx(key, "seed"));
        assert_eq!((pk.len(), seed.len()), (PUBKEY_SIZE, 60), "{name}");
        // The public seed is the seed's last 20 bytes and the key's first.
        assert_eq!(pk[..20], seed[40..], "{name}");
        let key_hash = kogany_pq::key_hash(SCHEME, &pk);
        assert_eq!(hx(key, "keyhash"), key_hash, "{name}");
        assert_ne!(key_hash, kogany_pq::key_hash(2, &pk), "{name}");
        let mut script = vec![0x20];
        script.extend_from_slice(&key_hash);
        script.extend_from_slice(&[0x50 + SCHEME, 0xc2]);
        assert_eq!(hx(key, "script"), script, "{name}");
        match int(key, "mode") {
            0 => regular += 1,
            1 => custody += 1,
            mode => panic!("{name}: mode {mode}"),
        }
    }
    assert!(regular > 0 && custody > 0);
    // One seed in the two modes is two keys.
    let by_name = |name: &str| keys.iter().find(|key| key["name"] == name).unwrap();
    let (a, b) = (by_name("hd-0"), by_name("hd-0-custody"));
    assert_eq!(a["seed"], b["seed"]);
    assert_ne!(a["pk"], b["pk"]);
}

/// Every honest signature of the vectors verifies under `YcashT`, through [`bonsai::verify`]
/// and the plain registry, and is refused by the registry of vault owners and tags.
#[test]
fn honest_vector_signatures_verify() {
    let doc = load_pinned("pq_bonsai_vectors.json");
    let keys = arr(&doc, "keys");
    let mut honest = 0;
    for row in arr(&doc, "spends") {
        let Some(signer) = row["signer"].as_str() else {
            continue;
        };
        let name = row["name"].as_str().unwrap();
        let (pk, sig) = split(&hx(row, "scriptSig"));
        let digest = msg32(&hx(row, "digest"));
        let key = keys.iter().find(|key| key["name"] == signer).unwrap();
        assert_eq!(hx(key, "pk"), pk, "{name}");
        assert!(bonsai::verify(&pk, &digest, &sig), "{name}");
        assert!(
            kogany_pq::verify_plain(SCHEME, &pk, &digest, &sig),
            "{name}"
        );
        assert!(!kogany_pq::verify(SCHEME, &pk, &digest, &sig), "{name}");
        assert!(
            zpq_blake2_160::is_canonical(&pk, &digest, CONTEXT, &sig),
            "{name}"
        );
        // Bonsai's bytes are no signature of another scheme.
        for scheme in [0, 1, 2, 4] {
            assert!(
                !kogany_pq::verify_plain(scheme, &pk, &digest, &sig),
                "{name}"
            );
        }
        honest += 1;
    }
    assert_eq!(honest, 10);
}

/// A key or signature of another length is refused, also when the rest is a good signature.
#[test]
fn other_lengths_are_refused() {
    let doc = load_pinned("pq_bonsai_vectors.json");
    let (pk, sig, digest) = parts(&doc, "all-regular");
    assert!(bonsai::verify(&pk, &digest, &sig));

    let longer = |bytes: &[u8]| [bytes, &[0u8][..]].concat();
    // One byte in front: the good bytes follow it whole (ycash6 `bonsai.cpp`, the size test).
    let led = |bytes: &[u8]| [&[0u8][..], bytes].concat();
    assert_eq!(led(&sig)[1..], sig[..]);
    for bad_sig in [
        &sig[..SIG_SIZE - 1],
        &sig[1..],
        &longer(&sig),
        &led(&sig),
        &[],
    ] {
        assert!(!bonsai::verify(&pk, &digest, bad_sig));
        assert!(!verify_with_context(&pk, &digest, CONTEXT, bad_sig));
        assert!(!kogany_pq::verify_plain(SCHEME, &pk, &digest, bad_sig));
    }
    for bad_pk in [
        &pk[..PUBKEY_SIZE - 1],
        &pk[1..],
        &longer(&pk),
        &led(&pk),
        &[],
    ] {
        assert!(!bonsai::verify(bad_pk, &digest, &sig));
        assert!(!verify_with_context(bad_pk, &digest, CONTEXT, &sig));
        assert!(!kogany_pq::verify_plain(SCHEME, bad_pk, &digest, &sig));
    }
    // The vectors' own rows: one signature byte less, and one more before the hash type.
    for name in ["signature-short", "signature-long"] {
        let items = pushes(&hx(spend(&doc, name), "scriptSig"));
        let mut bad_sig = items[..16].concat();
        bad_sig.pop();
        assert_ne!(bad_sig.len(), SIG_SIZE, "{name}");
        assert!(!bonsai::verify(&items[17], &digest, &bad_sig), "{name}");
    }
}

/// One changed bit in the key, the signature or the digest is refused.
#[test]
fn one_changed_bit_is_refused() {
    let doc = load_pinned("pq_bonsai_vectors.json");
    let (pk, sig, digest) = parts(&doc, "all-regular");
    for byte in [0, 19, 20, PUBKEY_SIZE - 1] {
        assert!(!bonsai::verify(&flip(&pk, byte, 0), &digest, &sig));
    }
    for byte in [0, 20, SIG_SIZE / 2, SIG_SIZE - 1] {
        assert!(!bonsai::verify(&pk, &digest, &flip(&sig, byte, 7)));
    }
    for byte in [0, 31] {
        assert!(!bonsai::verify(&pk, &msg32(&flip(&digest, byte, 0)), &sig));
    }
    // The rows that change one bit, and the bent roots.
    for name in [
        "key-bit",
        "key-bit-committed",
        "signature-bit-first",
        "signature-bit-last",
        "root-first-byte",
        "root-last-byte",
        "digit-sum-233-layer-2",
    ] {
        let (pk, sig, digest) = parts(&doc, name);
        assert!(!bonsai::verify(&pk, &digest, &sig), "{name}");
    }
}

/// The context is `YcashT`: a signature made under the empty context or under Zcash's `ZcashT`
/// is good there and refused here.
#[test]
fn the_context_is_ycasht() {
    let doc = load_pinned("pq_bonsai_vectors.json");
    for (name, made_under) in [
        ("context-empty", &b""[..]),
        ("context-zcash", ZCASH_CONTEXT),
    ] {
        let (pk, sig, digest) = parts(&doc, name);
        assert!(
            verify_with_context(&pk, &digest, made_under, &sig),
            "{name}"
        );
        assert!(!verify_with_context(&pk, &digest, CONTEXT, &sig), "{name}");
        assert!(!bonsai::verify(&pk, &digest, &sig), "{name}");
    }
    let (pk, sig, digest) = parts(&doc, "all-regular");
    for other in [&b""[..], ZCASH_CONTEXT, b"ycashT", b"YcashT\0", b"Ycash"] {
        assert!(!verify_with_context(&pk, &digest, other, &sig));
    }
}

/// A second qualifying counter verifies in every layer: the smallest counter is a rule for
/// signers, and a node must not refuse the signature.
#[test]
fn a_second_counter_verifies() {
    let doc = load_pinned("pq_bonsai_vectors.json");
    let honest = parts(&doc, "all-regular");
    for name in [
        "second-counter",
        "second-counter-layer-1",
        "second-counter-layer-2",
    ] {
        let (pk, sig, digest) = parts(&doc, name);
        assert_eq!((&pk, &digest), (&honest.0, &honest.2), "{name}");
        assert_ne!(sig, honest.1, "{name}");
        assert!(bonsai::verify(&pk, &digest, &sig), "{name}");
        assert!(
            !zpq_blake2_160::is_canonical(&pk, &digest, CONTEXT, &sig),
            "{name}"
        );
    }
}

/// The custody key of a seed is another key: its signature is good under it and under no other.
#[test]
fn the_mode_is_part_of_the_key() {
    let doc = load_pinned("pq_bonsai_vectors.json");
    let regular = parts(&doc, "all-regular");
    let custody = parts(&doc, "all-custody");
    assert_ne!(regular.0, custody.0);
    assert!(bonsai::verify(&custody.0, &custody.2, &custody.1));
    assert!(!bonsai::verify(&regular.0, &custody.2, &custody.1));
    assert!(!bonsai::verify(&custody.0, &regular.2, &regular.1));
    let (pk, sig, digest) = parts(&doc, "custody-key-for-regular");
    assert!(bonsai::verify(&pk, &digest, &sig));
    assert_eq!(pk, custody.0);
}

/// The library is one exact version, without its signer, and the lock file holds those bytes:
/// key and signature lengths do not tell revisions apart, so a range would let another verifier
/// in with a lock file update.
#[test]
fn the_library_is_pinned_exactly() {
    let root = common::testdata().join("../..");
    let read = |file: &str| std::fs::read_to_string(root.join(file)).unwrap();
    // Every line that names the library, wherever it stands: a `[patch]` table for it, as a
    // line or as a header, is a second line.
    let lines = |text: &str| -> Vec<String> {
        text.lines()
            .filter(|line| line.contains("zpq-blake2-160") || line.contains("zpq_blake2_160"))
            .filter(|line| !line.starts_with("description = "))
            .map(str::to_owned)
            .collect()
    };

    assert_eq!(
        lines(&read("Cargo.toml")),
        [r#"zpq-blake2-160 = { version = "=0.4.0", default-features = false }"#]
    );
    assert_eq!(
        lines(&read("crates/kogany-pq/Cargo.toml")),
        ["zpq-blake2-160 = { workspace = true }"]
    );
    // Cargo reads `[patch]` from its configuration too.
    assert_eq!(lines(&read(".cargo/config.toml")), [""; 0]);

    // One package of that name in the lock file, from crates.io, with the checksum ycash6 locks.
    let lock = read("Cargo.lock");
    let packages: Vec<&str> = lock
        .split("[[package]]")
        .filter(|package| package.contains("name = \"zpq-blake2-160\"\n"))
        .map(str::trim)
        .collect();
    assert_eq!(
        packages,
        [concat!(
            "name = \"zpq-blake2-160\"\n",
            "version = \"0.4.0\"\n",
            "source = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
            "checksum = \"07ca987b8fa532bd7443a30e8fd5043617cf4ccbb2111ecf0e9137f13d100308\"\n",
            "dependencies = [\n \"blake2\",\n]",
        )]
    );
}

/// Nothing between the verifier and the process catches a panic (`bonsai::verify_with_context`
/// says why): no Rayon panic handler in any crate, no call of `catch_unwind` in this crate, in
/// the script crate or in the two files a script check of a block passes through.
#[test]
fn nothing_catches_a_panic_of_the_verifier() {
    fn sources(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                sources(&path, out);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                out.push(path);
            }
        }
    }
    let crates = common::testdata().join("../../crates");
    let holders = |needle: &str, dirs: &[&str]| -> Vec<String> {
        let mut files = Vec::new();
        for dir in dirs {
            let dir = crates.join(dir);
            if dir.is_dir() {
                sources(&dir, &mut files);
            } else {
                files.push(dir);
            }
        }
        assert!(!files.is_empty());
        let mut found: Vec<String> = files
            .iter()
            .filter(|file| std::fs::read_to_string(file).unwrap().contains(needle))
            .map(|file| file.strip_prefix(&crates).unwrap().display().to_string())
            .collect();
        found.sort();
        found
    };

    let all: Vec<String> = std::fs::read_dir(&crates)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap() + "/src")
        .filter(|src| crates.join(src).is_dir())
        .collect();
    let all: Vec<&str> = all.iter().map(String::as_str).collect();
    assert!(all.contains(&"zakurad/src") && all.contains(&"zakura-consensus/src"));
    assert_eq!(holders("panic_handler(", &all), [""; 0]);
    // The pool the node builds is found by the same search.
    assert!(holders("build_global", &all).contains(&"zakurad/src/application.rs".to_owned()));

    assert_eq!(
        holders(
            "catch_unwind(",
            &[
                "kogany-pq/src",
                "zakura-script/src",
                "zakura-consensus/src/script.rs",
                "zakura-consensus/src/primitives.rs",
            ]
        ),
        [""; 0]
    );
}

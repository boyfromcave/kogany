// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! The multisig forms against `testdata/yellowback/pq_multisig_static.json`, the file ycash6
//! tests (checked against `PIN` first), and the edges of each rule.
//!
//! Replayed here: `constants` (`opcode`, `policytag`, `scheme`, `maxkeys`, `maxstandardk`,
//! `versions`), `keys` (the key hash and the key's addresses), `policies` (the policy, its
//! hash, script, scriptSig size and addresses), `invalid_policies`, `invalid_addresses`. The
//! relay rows (`sigops`, `dust`, `policies.standard` and `.sigops`, `constants.hashtype`,
//! `.maxstandardscriptsig` and `.branchids`) are replayed in `zakura-consensus`
//! `transaction/check/pq_multisig_standard/tests.rs`.
//!
//! The multisig address type ([`Address::PayToPqMultisig`]) is parsed only where this build has
//! multisig ([`crate::parameters::PqFeature::is_built`]), and this build does not, so the address
//! rows are read with the decoder of this file, [`decode_multisig_address`] (Base58Check of
//! `version:3 || policyHash:32`); [`policy_address_rows_replay`] fails once the parser takes
//! these texts, and the decoder then gives way to it.
//!
//! Not replayed, and why:
//!
//! - `keys.seed`, `derivations`: key generation and derivation. No Falcon key generation is in
//!   this tree; a node verifies only.
//! - `creates`, `records`, `policies.record`, `policies.create_error`: the wallet's
//!   `createpqmultisig` and its record. kogany has no wallet.
//! - `containers`, `large_containers`, `combines`, `signs`, and of `constants` `mincontainer`,
//!   `maxcontainer`, `maxcontainertext`, `cosignerlabel`: the signing container, a wallet
//!   format. kogany has no home for it.

use serde_json::Value;
use sha2::{Digest, Sha256};

use super::*;
use crate::{parameters::NetworkKind, transparent::Address};

/// `testdata/yellowback/pq_multisig_static.json`, after checking its SHA-256 against `PIN`.
fn load_static() -> Value {
    let name = "pq_multisig_static.json";
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/yellowback");
    let bytes = std::fs::read(dir.join(name)).expect("the vector file is present");
    let pin = std::fs::read_to_string(dir.join("PIN")).expect("PIN is present");
    let want = pin
        .lines()
        .filter(|line| !line.starts_with('#'))
        .find_map(|line| {
            let mut fields = line.split_whitespace();
            let sha = fields.next()?;
            (fields.next()? == format!("testdata/yellowback/{name}")).then(|| sha.to_owned())
        })
        .expect("the vector file is pinned in PIN");
    assert_eq!(
        hex::encode(Sha256::digest(&bytes)),
        want,
        "{name} differs from its PIN"
    );
    let vectors: Value = serde_json::from_slice(&bytes).expect("the vector file is JSON");
    assert_eq!(
        vectors["format"].as_str(),
        Some("ycash-pq-multisig-static-1")
    );
    vectors
}

fn rows<'a>(vectors: &'a Value, key: &str) -> &'a Vec<Value> {
    vectors[key]
        .as_array()
        .unwrap_or_else(|| panic!("{key} is an array"))
}

fn hex_field(row: &Value, key: &str) -> Vec<u8> {
    hex::decode(
        row[key]
            .as_str()
            .unwrap_or_else(|| panic!("{key} is a string")),
    )
    .unwrap_or_else(|_| panic!("{key} is hex"))
}

fn int_field(row: &Value, key: &str) -> usize {
    usize::try_from(
        row[key]
            .as_u64()
            .unwrap_or_else(|| panic!("{key} is a number")),
    )
    .expect("a small number")
}

/// A push of `data` as a spend writes it: a length byte, `OP_PUSHDATA1` or `OP_PUSHDATA2`.
fn push(data: &[u8]) -> Vec<u8> {
    let mut out = match data.len() {
        len @ 0..=0x4b => vec![u8::try_from(len).expect("below 76")],
        len @ 0x4c..=0xff => vec![0x4c, u8::try_from(len).expect("below 256")],
        len => {
            let len = u16::try_from(len).expect("a script element");
            [&[0x4d][..], &len.to_le_bytes()].concat()
        }
    };
    out.extend_from_slice(data);
    out
}

/// The scriptSig of `signers` signers with all-zero signatures and keys, then `policy`.
fn blank_script_sig(signers: usize, policy: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for _ in 0..signers {
        for len in PQ_MULTISIG_CHUNK_SIZES {
            out.extend(push(&vec![0; len]));
        }
    }
    out.extend(push(policy));
    out
}

/// A policy of `n` ascending key hashes that needs `k` signers. Not checked.
fn raw_policy(k: u8, n: u8) -> Vec<u8> {
    let mut policy = vec![k, n];
    for i in 0..n {
        policy.extend_from_slice(&[i.saturating_add(1); 32]);
    }
    policy
}

#[test]
fn constants_are_the_files() {
    let vectors = load_static();
    let constants = &vectors["constants"];
    assert_eq!(
        int_field(constants, "opcode"),
        usize::from(OP_CHECKPQMULTISIG)
    );
    assert_eq!(
        constants["policytag"].as_str().map(str::as_bytes),
        Some(&PQ_MULTISIG_POLICY_TAG[..])
    );
    assert_eq!(
        int_field(constants, "scheme"),
        usize::from(PQ_MULTISIG_SCHEME)
    );
    assert_eq!(int_field(constants, "maxkeys"), MAX_PQ_MULTISIG_KEYS);
    assert_eq!(
        int_field(constants, "maxstandardk"),
        MAX_STANDARD_PQ_MULTISIG_K
    );
    // 667 bytes of signature and hash type, 897 of key, each cut at 520.
    assert_eq!(PQ_MULTISIG_CHUNK_SIZES, [520, 667 - 520, 520, 897 - 520]);
    // one 3-byte address version for each network, all different
    let versions = NETWORKS.map(|(name, _)| address_version(&vectors, name));
    assert!(versions[0] != versions[1] && versions[1] != versions[2] && versions[0] != versions[2]);
}

// ---- keys and addresses ---------------------------------------------------------------------

/// The networks of the address rows, by the file's name.
const NETWORKS: [(&str, NetworkKind); 3] = [
    ("main", NetworkKind::Mainnet),
    ("test", NetworkKind::Testnet),
    ("regtest", NetworkKind::Regtest),
];

/// `constants.versions` of `network`: the three bytes that begin a multisig address.
fn address_version(vectors: &Value, network: &str) -> [u8; 3] {
    hex_field(&vectors["constants"]["versions"], network)
        .try_into()
        .expect("a version is 3 bytes")
}

/// Why a text is no multisig address of a network.
#[derive(Debug, Eq, PartialEq)]
enum AddressError {
    /// Not Base58, or the checksum is wrong.
    Checksum,
    /// The payload is not 35 bytes; holds its length.
    Length(usize),
    /// The payload does not begin with the network's version; holds what it begins with.
    Version([u8; 3]),
}

/// The policy hash of the multisig address `text` under `version`:
/// `Base58Check(version:3 || policyHash:32)` (multisig spec section 3). The test's decoder, until
/// the address type is in this tree.
fn decode_multisig_address(text: &str, version: [u8; 3]) -> Result<[u8; 32], AddressError> {
    let payload = bs58::decode(text)
        .with_check(None)
        .into_vec()
        .map_err(|_| AddressError::Checksum)?;
    let Ok(payload) = <[u8; 35]>::try_from(&payload[..]) else {
        return Err(AddressError::Length(payload.len()));
    };
    let [v0, v1, v2, hash @ ..] = payload;
    if [v0, v1, v2] != version {
        return Err(AddressError::Version([v0, v1, v2]));
    }
    Ok(hash)
}

/// Every `keys` row: the key is a Falcon key, its hash is `SHA256(0x02 || pk)`, and each of its
/// addresses is the plain post-quantum address of that hash on its network. The key hashes of
/// every policy row are hashes of these keys.
#[test]
fn key_rows_replay() {
    let vectors = load_static();
    let keys = rows(&vectors, "keys");
    assert_eq!(keys.len(), 16);
    let mut hashes = std::collections::BTreeSet::new();
    for row in keys {
        let pk = hex_field(row, "pk");
        assert_eq!(pk.len(), 897);
        let hash: [u8; 32] = Sha256::new()
            .chain_update([PQ_MULTISIG_SCHEME])
            .chain_update(&pk)
            .finalize()
            .into();
        assert_eq!(hash.to_vec(), hex_field(row, "hash"));
        assert!(hashes.insert(hash), "a key twice");
        for (name, network_kind) in NETWORKS {
            let text = row["addresses"][name].as_str().expect("address");
            assert_eq!(
                text.parse::<Address>().ok(),
                Some(Address::PayToPqKeyHash {
                    network_kind,
                    scheme: PQ_MULTISIG_SCHEME,
                    key_hash: hash,
                }),
                "{name} {text}"
            );
        }
    }
    let mut used = 0;
    for row in rows(&vectors, "policies") {
        let policy = PqMultisigPolicy::parse(&hex_field(row, "policy")).expect("well formed");
        for key_hash in &policy.key_hashes {
            assert!(hashes.contains(key_hash), "{}", row["name"]);
            used += 1;
        }
    }
    assert!(used >= 16, "the policies do use the keys: {used}");
}

/// Every address of every `policies` row is `Base58Check(version || policyHash)` of its
/// network, for the hash of the row's policy and of the row's script, and of no other network.
#[test]
fn policy_address_rows_replay() {
    let vectors = load_static();
    let policies = rows(&vectors, "policies");
    assert_eq!(policies.len(), 13);
    let mut seen = std::collections::BTreeSet::new();
    for row in policies {
        let hash = pq_multisig_policy_hash(&hex_field(row, "policy"));
        let id = Script::new(&hex_field(row, "script"))
            .pq_multisig_id()
            .expect("a multisig output");
        assert_eq!(id.policy_hash, hash);
        for (name, _) in NETWORKS {
            let text = row["addresses"][name].as_str().expect("address");
            let version = address_version(&vectors, name);
            assert_eq!(
                decode_multisig_address(text, version),
                Ok(hash),
                "{} {name}",
                row["name"]
            );
            // and written back, byte for byte
            let payload = [&version[..], &hash[..]].concat();
            assert_eq!(bs58::encode(payload).with_check().into_string(), text);
            for (other, _) in NETWORKS.into_iter().filter(|(other, _)| *other != name) {
                assert_eq!(
                    decode_multisig_address(text, address_version(&vectors, other)),
                    Err(AddressError::Version(version)),
                    "{text} on {other}"
                );
            }
            // This build has multisig: the parser reads the text as the policy hash.
            assert!(
                matches!(
                    text.parse::<Address>(),
                    Ok(Address::PayToPqMultisig { policy_hash, .. }) if policy_hash == hash
                ),
                "{text}"
            );
            assert!(seen.insert(text.to_owned()), "an address twice");
        }
    }
    assert_eq!(seen.len(), 39);
}

/// Every `policies` row: the policy parses to the row's k and its hashes in ascending order,
/// hashes to the row's hash, and gives the row's script and scriptSig size.
#[test]
fn policy_rows_replay() {
    let vectors = load_static();
    let policies = rows(&vectors, "policies");
    assert_eq!(policies.len(), 13);
    for row in policies {
        let name = row["name"].as_str().expect("name");
        let (k, n) = (int_field(row, "k"), int_field(row, "n"));
        let bytes = hex_field(row, "policy");
        let policy = PqMultisigPolicy::parse(&bytes).unwrap_or_else(|| panic!("{name}: parses"));
        assert_eq!(usize::from(policy.k), k, "{name}");
        assert_eq!(policy.key_hashes.len(), n, "{name}");
        let mut supplied: Vec<Vec<u8>> = rows(row, "keyhashes")
            .iter()
            .map(|hash| hex::decode(hash.as_str().expect("a hash")).expect("hex"))
            .collect();
        supplied.sort();
        assert_eq!(
            policy
                .key_hashes
                .iter()
                .map(|hash| hash.to_vec())
                .collect::<Vec<_>>(),
            supplied,
            "{name}: the supplied hashes, sorted"
        );

        let policy_hash = pq_multisig_policy_hash(&bytes);
        assert_eq!(policy_hash.to_vec(), hex_field(row, "policyhash"), "{name}");
        let id = PqMultisigId {
            scheme: PQ_MULTISIG_SCHEME,
            policy_hash,
        };
        let script = id.script();
        assert_eq!(script.as_raw_bytes(), hex_field(row, "script"), "{name}");
        assert_eq!(script.pq_multisig_id(), Some(id), "{name}");
        assert_eq!(script.pq_key_id(), None, "{name}: not a single-key output");

        let size = int_field(row, "scriptsig_size");
        assert_eq!(pq_multisig_script_sig_size(k, n), size, "{name}");
        assert_eq!(pq_multisig_spend_input_size(k, n), size + 43, "{name}");
        let script_sig = blank_script_sig(k, &bytes);
        assert_eq!(script_sig.len(), size, "{name}: as built");
        let spend = PqMultisigSpend::parse(&script_sig).expect("a blank spend parses");
        assert_eq!(spend.policy, policy, "{name}");
        assert_eq!(spend.pushes, 4 * k + 1, "{name}");
        assert!(spend.has_exact_pushes(), "{name}");
    }
}

/// Every `invalid_policies` row is refused, and the file names the interpreter's error for it.
#[test]
fn invalid_policy_rows_replay() {
    let vectors = load_static();
    let invalid = rows(&vectors, "invalid_policies");
    assert_eq!(invalid.len(), 16);
    for row in invalid {
        assert_eq!(row["error"].as_str(), Some("PQ_MULTISIG_POLICY"));
        assert_eq!(
            PqMultisigPolicy::parse(&hex_field(row, "policy")),
            None,
            "{}",
            row["reason"]
        );
    }
}

/// The bounds of a policy, one fault at a time beside the nearest accepted value.
#[test]
fn policy_bounds() {
    for n in 1..=16u8 {
        for k in 0..=17u8 {
            assert_eq!(
                PqMultisigPolicy::parse(&raw_policy(k, n)).is_some(),
                (1..=n).contains(&k),
                "{k} of {n}"
            );
        }
    }
    // n: 0 and 17 with their own number of hashes
    assert_eq!(PqMultisigPolicy::parse(&[1, 0]), None);
    assert_eq!(PqMultisigPolicy::parse(&[0, 0]), None);
    assert_eq!(PqMultisigPolicy::parse(&raw_policy(1, 17)), None);
    assert_eq!(PqMultisigPolicy::parse(&[]), None);
    assert_eq!(PqMultisigPolicy::parse(&[1]), None);

    // length: one byte less, one more, one hash less, one more
    let good = raw_policy(2, 3);
    assert!(PqMultisigPolicy::parse(&good).is_some());
    assert_eq!(PqMultisigPolicy::parse(&good[..good.len() - 1]), None);
    assert_eq!(
        PqMultisigPolicy::parse(&[&good[..], &[0xff]].concat()),
        None
    );
    assert_eq!(PqMultisigPolicy::parse(&good[..good.len() - 32]), None);
    assert_eq!(
        PqMultisigPolicy::parse(&[&good[..], &[0xff; 32]].concat()),
        None
    );

    // order: equal neighbours, a swap, and a difference in the last byte only
    let with_hashes = |hashes: &[[u8; 32]]| {
        let mut policy = vec![1, u8::try_from(hashes.len()).expect("a few")];
        hashes
            .iter()
            .for_each(|hash| policy.extend_from_slice(hash));
        PqMultisigPolicy::parse(&policy)
    };
    let (low, mut high) = ([7u8; 32], [7u8; 32]);
    high[31] = 8;
    assert!(with_hashes(&[low, high]).is_some());
    assert_eq!(with_hashes(&[high, low]), None);
    assert_eq!(with_hashes(&[low, low]), None);
    // unsigned bytes, the first byte first: 0x80.. is above 0x7f.., and 01 00.. above 00 ff..
    let mut first = [0xffu8; 32];
    first[0] = 0x00;
    let mut second = [0x00u8; 32];
    second[0] = 0x01;
    assert!(with_hashes(&[first, second]).is_some());
    assert_eq!(with_hashes(&[second, first]), None);
    assert!(with_hashes(&[[0x7f; 32], [0x80; 32]]).is_some());
    assert_eq!(with_hashes(&[[0x80; 32], [0x7f; 32]]), None);
    // a late pair out of order
    assert_eq!(with_hashes(&[[1; 32], [2; 32], [4; 32], [3; 32]]), None);
}

/// The hash commits the tag, the scheme byte and every byte of the policy.
#[test]
fn policy_hash_is_tagged() {
    let policy = raw_policy(2, 3);
    let mut preimage = b"YcashPQMultisig1".to_vec();
    preimage.push(2);
    preimage.extend_from_slice(&policy);
    let want: [u8; 32] = Sha256::digest(&preimage).into();
    assert_eq!(pq_multisig_policy_hash(&policy), want);
    let plain: [u8; 32] = Sha256::digest(&policy).into();
    assert_ne!(pq_multisig_policy_hash(&policy), plain);
    assert_ne!(
        pq_multisig_policy_hash(&policy),
        pq_multisig_policy_hash(&raw_policy(1, 3)),
        "k is in the hash"
    );
}

/// The output kind is the exact 35 bytes and nothing near them.
#[test]
fn output_kind_is_exact() {
    let id = PqMultisigId {
        scheme: PQ_MULTISIG_SCHEME,
        policy_hash: [0x11; 32],
    };
    let good = id.script().as_raw_bytes().to_vec();
    assert_eq!(good.len(), 35);
    assert_eq!((good[0], good[33], good[34]), (0x20, 0x52, 0xc3));
    assert_eq!(Script::new(&good).pq_multisig_id(), Some(id));

    let mut near = Vec::new();
    for (at, byte) in [
        (0, 0x1f),
        (0, 0x21),
        (33, 0x51),
        (33, 0x53),
        (34, 0xc2),
        (34, 0xc4),
    ] {
        let mut script = good.clone();
        script[at] = byte;
        near.push(script);
    }
    near.push([&good[..], &[0x51]].concat());
    near.push(good[..34].to_vec());
    near.push(good[1..].to_vec());
    // the scheme as a one-byte push, a 31- and a 33-byte hash with the right ends
    near.push([&good[..33], &[0x01, 0x02, 0xc3]].concat());
    near.push([&[0x1f][..], &[0x11; 31], &[0x52, 0xc3]].concat());
    near.push([&[0x21][..], &[0x11; 33], &[0x52, 0xc3]].concat());
    // the right ends around a hash of 31 and of 33 bytes
    near.push([&[0x20][..], &[0x11; 31], &[0x52, 0xc3]].concat());
    near.push([&[0x20][..], &[0x11; 33], &[0x52, 0xc3]].concat());
    near.push(Vec::new());
    for script in near {
        assert_eq!(
            Script::new(&script).pq_multisig_id(),
            None,
            "{}",
            hex::encode(&script)
        );
    }

    // The single-key output of the same hash is another kind, both ways.
    let mut single = good.clone();
    single[34] = 0xc2;
    assert!(Script::new(&single).pq_key_id().is_some());
    assert_eq!(Script::new(&single).pq_multisig_id(), None);
    assert_eq!(Script::new(&good).pq_key_id(), None);
    assert_eq!(
        Script::new(&good)
            .destination()
            .map(|d| matches!(d, crate::transparent::Destination::PqMultisig(_))),
        Some(true)
    );
}

/// What a scriptSig says: only pushes, the last one a well-formed policy, and their number.
#[test]
fn spend_parse() {
    let policy = raw_policy(2, 3);
    let good = blank_script_sig(2, &policy);
    let spend = PqMultisigSpend::parse(&good).expect("parses");
    assert_eq!((spend.policy.k, spend.pushes), (2, 9));
    assert!(spend.has_exact_pushes());

    // one push more or less: still a policy, not the exact number
    for script_sig in [
        [&[0x00][..], &good[..]].concat(),
        [&[0x51][..], &good[..]].concat(),
        blank_script_sig(1, &policy),
        blank_script_sig(3, &policy),
        push(&policy),
    ] {
        let spend = PqMultisigSpend::parse(&script_sig).expect("the last push is the policy");
        assert_eq!(spend.policy.k, 2);
        assert!(!spend.has_exact_pushes(), "{} pushes", spend.pushes);
    }

    // not only pushes, before or after the policy
    assert_eq!(
        PqMultisigSpend::parse(&[&[0x61][..], &good[..]].concat()),
        None
    );
    assert_eq!(PqMultisigSpend::parse(&[&good[..], &[0x61]].concat()), None);
    assert_eq!(
        PqMultisigSpend::parse(&[&[0xc3][..], &good[..]].concat()),
        None
    );
    // OP_RESERVED and OP_16 are pushes to `IsPushOnly`; 0x61 is the first opcode that is not
    assert!(PqMultisigSpend::parse(&[&[0x50][..], &good[..]].concat()).is_some());
    assert!(PqMultisigSpend::parse(&[&[0x60][..], &good[..]].concat()).is_some());
    // the last push is not the policy
    assert_eq!(PqMultisigSpend::parse(&[&good[..], &[0x00]].concat()), None);
    assert_eq!(PqMultisigSpend::parse(&[&good[..], &[0x52]].concat()), None);
    assert_eq!(
        PqMultisigSpend::parse(&blank_script_sig(2, &raw_policy(0, 3))),
        None
    );
    // cut inside a push, and empty
    assert_eq!(PqMultisigSpend::parse(&good[..good.len() - 1]), None);
    assert_eq!(PqMultisigSpend::parse(&[]), None);

    // The size of a push is not asked (ycash6 `PQMultisigInputSigOps`: "the scriptSig may have
    // any form"): a push above 520 bytes, of each width, before the policy of a 1-of-1.
    let policy = raw_policy(1, 1);
    for big in [
        [&[0x4d, 0x09, 0x02][..], &[0; 521]].concat(),
        [&[0x4d, 0xff, 0xff][..], &[0; 65_535]].concat(),
        [&[0x4e, 0x09, 0x02, 0x00, 0x00][..], &[0; 521]].concat(),
        [&[0x4e, 0x00, 0x00, 0x01, 0x00][..], &[0; 65_536]].concat(),
    ] {
        let script_sig = [&big[..], &[0x00, 0x00, 0x00], &push(&policy)].concat();
        let spend = PqMultisigSpend::parse(&script_sig).expect("a large push is a push");
        assert_eq!((spend.policy.k, spend.pushes), (1, 5));
        assert!(spend.has_exact_pushes());
    }
}

/// Sizes: the table of the multisig spec 3.4, its corners and its formula.
#[test]
fn sizes_are_the_specifications() {
    for (k, n, size) in [
        (1, 1, 1_610),
        (1, 2, 1_642),
        (2, 2, 3_217),
        (1, 3, 1_675),
        (5, 7, 8_103),
        (1, 8, 1_836),
        (5, 16, 8_392),
        (6, 6, 9_646),
        (6, 16, 9_967),
    ] {
        assert_eq!(pq_multisig_script_sig_size(k, n), size, "{k} of {n}");
    }
    for n in 1..=16usize {
        for k in 1..=n {
            let prefix = match n {
                1..=2 => 1,
                3..=7 => 2,
                _ => 3,
            };
            let size = 1_575 * k + 2 + 32 * n + prefix;
            assert_eq!(pq_multisig_script_sig_size(k, n), size, "{k} of {n}");
            let built = blank_script_sig(
                k,
                &raw_policy(u8::try_from(k).unwrap(), u8::try_from(n).unwrap()),
            );
            assert_eq!(built.len(), size, "{k} of {n}: as built");
            assert_eq!(pq_multisig_spend_input_size(k, n), size + 43);
        }
    }
    // the largest standard spend
    assert_eq!(
        pq_multisig_spend_input_size(MAX_STANDARD_PQ_MULTISIG_K, MAX_PQ_MULTISIG_KEYS),
        8_435
    );
    // ycash6's rows (`spend_input_size`, `src/test/pq_multisig_policy_tests.cpp`)
    for (k, n, size) in [
        (2, 3, 3_293),
        (3, 5, 4_932),
        (5, 9, 8_211),
        (5, 16, 8_435),
        (6, 16, 9_967 + 43),
    ] {
        assert_eq!(pq_multisig_spend_input_size(k, n), size, "{k} of {n}");
    }
    // and 0 for a `k` and `n` no policy has: ycash6's five pairs, then every pair up to 20
    for (k, n) in [(0, 1), (0, 0), (2, 1), (1, 17), (17, 17)] {
        assert_eq!(pq_multisig_spend_input_size(k, n), 0, "{k} of {n}");
    }
    for n in 0..=20usize {
        for k in 0..=20usize {
            let in_range = (1..=MAX_PQ_MULTISIG_KEYS).contains(&n) && (1..=n).contains(&k);
            assert_eq!(
                pq_multisig_spend_input_size(k, n) != 0,
                in_range,
                "{k} of {n}"
            );
        }
    }
    assert_eq!(pq_multisig_spend_input_size(usize::MAX, usize::MAX), 0);
    assert_eq!(pq_multisig_spend_input_size(1, usize::MAX), 0);
    assert_eq!(pq_multisig_spend_pushes(0), 1);
    assert_eq!(pq_multisig_spend_pushes(5), 21);
    assert_eq!(pq_multisig_spend_pushes(255), 1_021);
}

/// Every `invalid_addresses` row is refused on its network, and for the row's reason: a wrong
/// checksum, a payload one byte short or long, a version of no network, the version of another
/// network (there the text is one of the file's valid addresses), or another address form.
#[test]
fn invalid_address_rows_are_refused() {
    let vectors = load_static();
    let invalid = rows(&vectors, "invalid_addresses");
    assert_eq!(invalid.len(), 18);
    let versions = NETWORKS.map(|(name, _)| address_version(&vectors, name));
    let valid: std::collections::BTreeSet<&str> = rows(&vectors, "policies")
        .iter()
        .chain(rows(&vectors, "creates"))
        .flat_map(|row| match &row["addresses"] {
            Value::Object(addresses) => addresses.values().filter_map(Value::as_str).collect(),
            _ => row["address"].as_str().into_iter().collect::<Vec<_>>(),
        })
        .collect();
    let mut reasons = std::collections::BTreeMap::<&str, u32>::new();
    for row in invalid {
        let text = row["address"].as_str().expect("address");
        let reason = row["reason"].as_str().expect("reason");
        let network = row["network"].as_str().expect("network");
        let got = decode_multisig_address(text, address_version(&vectors, network));
        match reason {
            "bad-checksum" => assert_eq!(got, Err(AddressError::Checksum), "{text}"),
            "truncated" => assert_eq!(got, Err(AddressError::Length(34)), "{text}"),
            "extended" => assert_eq!(got, Err(AddressError::Length(36)), "{text}"),
            "unknown-version" | "yed-form" => {
                let Err(AddressError::Version(version)) = got else {
                    panic!("{reason} {text}: {got:?}");
                };
                assert!(!versions.contains(&version), "{reason} {text}");
            }
            "other-network" => {
                let Err(AddressError::Version(version)) = got else {
                    panic!("{reason} {text}: {got:?}");
                };
                assert!(versions.contains(&version), "{text}");
                assert!(decode_multisig_address(text, version).is_ok());
                assert!(valid.contains(text), "{text} is valid on its own network");
            }
            other => panic!("reason {other}"),
        }
        *reasons.entry(reason).or_default() += 1;
        if reason != "other-network" {
            // No address of any kind. (A valid address of another network is decided by the
            // caller's network, not by the parser.)
            assert!(text.parse::<Address>().is_err(), "{reason} {text}");
        }
    }
    assert_eq!(reasons.len(), 6);
    assert!(reasons.values().all(|rows| *rows == 3), "{reasons:?}");
}

//! beta7 IN-7b: Bonsai and Falcon multisig addresses, as ycash6 answers for them (ycash6
//! `src/test/pq_hooks_forms_tests.cpp`), on the vectors of `testdata/yellowback`.

use zakura_chain::{
    amount::Amount,
    parameters::{
        testnet::{ConfiguredActivationHeights, RegtestParameters},
        Network, PqFeature,
    },
    transparent::{self, pq_multisig::force_pq_forms_built},
};

use crate::methods::types::{validate_address, z_validate_address};

const ALL: fn(PqFeature) -> bool = |_| true;

fn vectors(name: &str) -> serde_json::Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/yellowback")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(path).expect("vector file")).expect("json")
}

/// Regtest with PQREADY at 10 and Bonsai at 20.
fn bonsai_regtest() -> Network {
    Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
        overwinter: Some(1),
        sapling: Some(1),
        blossom: Some(1),
        heartwood: Some(1),
        canopy: Some(1),
        pqready: Some(10),
        pq_bonsai: Some(20),
        ..Default::default()
    }))
}

/// The vector's (address on regtest, script hex, the hash) for the first Bonsai key and policy.
fn forms() -> [(String, String, String); 2] {
    let b = vectors("pq_bonsai_vectors.json");
    let m = vectors("pq_multisig_static.json");
    let k = &b["keys"][0];
    let p = &m["policies"][0];
    let s = |v: &serde_json::Value| v.as_str().expect("string").to_owned();
    [
        (
            s(&k["addresses"]["regtest"]),
            s(&k["script"]),
            s(&k["keyhash"]),
        ),
        (
            s(&p["addresses"]["regtest"]),
            s(&p["script"]),
            s(&p["policyhash"]),
        ),
    ]
}

/// The address the index writes for an output of `script` equals the one the RPCs read from
/// the address text, so `getaddressbalance`, `getaddressutxos` and `getaddressdeltas` find its
/// rows, under the variant and key ycash6 uses (`P2PQPKH` / `P2PQMULTISIG`,
/// `Hash160(n || hash)`), and answer with the caller's text.
#[test]
fn the_index_and_the_rpcs_agree_on_both_forms() {
    force_pq_forms_built(Some(ALL));
    let network = bonsai_regtest();
    for (n, (text, script, hash)) in [3u8, 2].into_iter().zip(forms()) {
        let script = transparent::Script::new(&hex::decode(&script).unwrap());
        let output = transparent::Output {
            value: Amount::try_from(500).unwrap(),
            lock_script: script.clone(),
        };
        let indexed = output.address(&network).expect("indexed where built");
        let requested = super::insight_address_on(&network, &text).expect("decoded");
        assert_eq!(indexed, requested);
        assert_eq!(indexed.to_string(), text);
        assert_eq!(indexed.script(), script);
        let mut pre = vec![n];
        pre.extend(hex::decode(&hash).unwrap());
        assert_eq!(indexed.hash_bytes(), kogany_vault::template::hash160(&pre));
        match (n, indexed) {
            (3, transparent::Address::PayToPqKeyHash { scheme: 3, .. }) => {}
            (2, transparent::Address::PayToPqMultisig { .. }) => {}
            other => panic!("{other:?}"),
        }
        // The verbose scriptPubKey names the address, with ycashd's type.
        let (req, kind, addresses) = super::super::ycash_script::script_pub_key_fields(
            &script,
            "nonstandard".into(),
            &network,
        );
        assert_eq!(req, Some(1));
        assert_eq!(kind, if n == 3 { "pqpubkeyhash" } else { "pqmultisig" });
        assert_eq!(addresses, Some(vec![text.clone()]));
    }
    force_pq_forms_built(None);
}

/// Not built (the test's stand-in; this release builds both): neither form is an address, an output of either is not indexed,
/// and the scripts are nonstandard as for 6.25.0-beta6. REJECTED: `rqb…`, `rqk…`.
#[test]
fn not_built_both_forms_are_refused() {
    assert!(PqFeature::Bonsai.is_built() && PqFeature::Multisig.is_built());
    force_pq_forms_built(Some(|_| false));
    let network = bonsai_regtest();
    for (text, script, _) in forms() {
        assert_eq!(super::insight_address_on(&network, &text), None);
        assert!(
            !validate_address::validate_address(network.clone(), text.clone())
                .unwrap()
                .is_valid()
        );
        assert!(
            !z_validate_address::z_validate_address(network.clone(), text.clone())
                .unwrap()
                .is_valid()
        );
        let output = transparent::Output {
            value: Amount::try_from(500).unwrap(),
            lock_script: transparent::Script::new(&hex::decode(&script).unwrap()),
        };
        assert_eq!(output.address(&network), None);
    }
    force_pq_forms_built(None);
}

/// A Bonsai address needs a network with a Bonsai height (ycash6 `BonsaiVersionIfBuilt`).
#[test]
fn bonsai_needs_the_network_height() {
    force_pq_forms_built(Some(ALL));
    let [(text, ..), _] = forms();
    let plain = Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
        canopy: Some(1),
        pqready: Some(10),
        ..Default::default()
    }));
    assert_eq!(super::insight_address_on(&plain, &text), None);
    assert!(!validate_address::validate_address(plain, text)
        .unwrap()
        .is_valid());
    force_pq_forms_built(None);
}

/// `validateaddress` and `z_validateaddress` give ycash6's fields (`rpc_address_answers`).
#[test]
fn validateaddress_answers_as_ycash6() {
    force_pq_forms_built(Some(ALL));
    let network = bonsai_regtest();
    let [(bonsai, bscript, bhash), (ms, mscript, mhash)] = forms();

    let v = serde_json::to_value(
        validate_address::validate_address(network.clone(), bonsai.clone()).unwrap(),
    )
    .unwrap();
    assert_eq!(
        v,
        serde_json::json!({
            "isvalid": true, "address": bonsai, "scriptPubKey": bscript, "isscript": false,
            "pqscheme": 3, "pqschemename": "unknown", "pqkeyhash": bhash,
        })
    );
    let z = serde_json::to_value(
        z_validate_address::z_validate_address(network.clone(), bonsai.clone()).unwrap(),
    )
    .unwrap();
    assert_eq!(
        z,
        serde_json::json!({
            "isvalid": true, "address": bonsai, "address_type": "pq", "type": "pq",
            "pqscheme": 3, "pqschemename": "unknown", "pqkeyhash": bhash,
        })
    );

    let info = serde_json::json!({"policyhash": mhash, "k": null, "n": null});
    let v = serde_json::to_value(
        validate_address::validate_address(network.clone(), ms.clone()).unwrap(),
    )
    .unwrap();
    assert_eq!(
        v,
        serde_json::json!({
            "isvalid": true, "address": ms, "scriptPubKey": mscript, "isscript": false,
            "pqscheme": 2, "pqmultisig": info,
        })
    );
    let z = serde_json::to_value(
        z_validate_address::z_validate_address(network.clone(), ms.clone()).unwrap(),
    )
    .unwrap();
    assert_eq!(
        z,
        serde_json::json!({
            "isvalid": true, "address": ms, "address_type": "pqmultisig",
            "type": "pqmultisig", "isscript": false, "pqscheme": 2, "pqmultisig": info,
        })
    );
    force_pq_forms_built(None);
}

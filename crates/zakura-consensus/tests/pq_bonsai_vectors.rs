//! Bonsai, `OP_CHECKPQSIG` scheme 0x03, through the script verifier: every spend of
//! `testdata/yellowback/pq_bonsai_vectors.json` has ycash6's result and `ScriptErrorString`
//! text, and scheme 3 follows its flag and the network's Bonsai height.
//!
//! Bonsai is not switched on (`PqFeature::Bonsai.is_built()` is false), so the consensus flags
//! never hold `PqBonsai`. The replays add that one flag to the flags of a height where the
//! network's parameters admit Bonsai.
#![cfg(feature = "ycash")]

use std::{path::PathBuf, sync::Arc};

use serde_json::Value;
use sha2::{Digest, Sha256};

use zakura_chain::{
    amount::Amount,
    block::Height,
    parameters::{
        testnet::{ConfiguredActivationHeights, RegtestParameters},
        Network, NetworkUpgrade, PqFeature,
    },
    serialization::ZcashDeserializeInto,
    transaction::Transaction,
    transparent,
};
use zakura_script::{script_error_string, script_flags, CachedFfiTransaction, ScriptContext};
use zcash_script::interpreter::Flags;

const PQREADY_HEIGHT: u32 = 10;
const BONSAI_HEIGHT: u32 = 15;
const VAULT_HEIGHT: u32 = 20;

const PQ_SCHEME: &str = "OP_CHECKPQSIG scheme unknown or not active";
const BAD_OPCODE: &str = "Opcode missing or not understood";
const MINIMAL_DATA: &str = "Data push larger than necessary";

/// A regtest with PQREADY and Falcon at `PQREADY_HEIGHT`, the Bonsai height `bonsai` and Vault
/// at `vault`.
fn regtest(bonsai: Option<u32>, vault: Option<u32>) -> Network {
    Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
        overwinter: Some(1),
        sapling: Some(1),
        blossom: Some(1),
        heartwood: Some(1),
        canopy: Some(1),
        pqready: Some(PQREADY_HEIGHT),
        pq_falcon: Some(PQREADY_HEIGHT),
        pq_bonsai: bonsai,
        vault,
        ..Default::default()
    }))
}

/// Loads a pinned vector file after checking it against `testdata/yellowback/PIN`.
fn load_pinned(name: &str) -> Value {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/yellowback");
    let bytes = std::fs::read(dir.join(name)).expect("the vector file");
    let pin = std::fs::read_to_string(dir.join("PIN")).expect("PIN");
    let want = pin
        .lines()
        .filter(|line| !line.starts_with('#'))
        .find_map(|line| {
            let mut fields = line.split_whitespace();
            let sha = fields.next()?;
            (fields.next()? == format!("testdata/yellowback/{name}")).then_some(sha)
        })
        .unwrap_or_else(|| panic!("{name} is not pinned in PIN"));
    assert_eq!(
        hex::encode(Sha256::digest(&bytes)),
        want,
        "{name} differs from its PIN"
    );
    serde_json::from_slice(&bytes).expect("JSON")
}

fn hx(value: &Value, key: &str) -> Vec<u8> {
    hex::decode(value[key].as_str().unwrap_or_else(|| panic!("{key}: hex"))).expect("hex")
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or_else(|| panic!("{key}: text"))
}

fn spends(doc: &Value) -> &Vec<Value> {
    assert_eq!(doc["format"], "ycash-pq-bonsai-vectors-1");
    doc["spends"].as_array().expect("spends")
}

fn spend<'a>(doc: &'a Value, name: &str) -> &'a Value {
    spends(doc)
        .iter()
        .find(|row| row["name"] == name)
        .unwrap_or_else(|| panic!("no spend {name}"))
}

/// The flags a row names (ycash6 `SCRIPT_VERIFY_*`).
fn named_flags(row: &Value) -> Flags {
    row["flags"]
        .as_array()
        .expect("flags")
        .iter()
        .map(|name| match name.as_str().expect("a flag name") {
            "P2SH" => Flags::P2SH,
            "CHECKLOCKTIMEVERIFY" => Flags::CHECKLOCKTIMEVERIFY,
            "CHECKSEQUENCEVERIFY" => Flags::CHECKSEQUENCEVERIFY,
            "STRICTENC" => Flags::StrictEnc,
            "MINIMALDATA" => Flags::MinimalData,
            "VAULT" => Flags::Vault,
            "PQ" => Flags::Pq,
            "PQ_FALCON" => Flags::PqFalcon,
            "PQ_BONSAI" => Flags::PqBonsai,
            other => panic!("flag {other}"),
        })
        .fold(Flags::empty(), |all, flag| all | flag)
}

/// The flags of the vectors that no consensus height of this build sets: the two relay flags,
/// and `PqBonsai` while Bonsai is not built.
const ADDED_FLAGS: Flags = Flags::StrictEnc
    .union(Flags::MinimalData)
    .union(Flags::PqBonsai);

/// A context whose flags are exactly `flags`: the consensus flags of a network and a height,
/// which must give every other flag of the row, with `flags`' part of [`ADDED_FLAGS`] on top.
fn context_with(flags: Flags) -> ScriptContext {
    let consensus = flags - ADDED_FLAGS;
    let pq = Flags::P2SH | Flags::CHECKLOCKTIMEVERIFY | Flags::Pq | Flags::PqFalcon;
    let (network, height) = if consensus == Flags::P2SH | Flags::CHECKLOCKTIMEVERIFY {
        (regtest(Some(BONSAI_HEIGHT), None), PQREADY_HEIGHT - 1)
    } else if consensus == pq {
        (regtest(Some(BONSAI_HEIGHT), None), BONSAI_HEIGHT)
    } else if consensus == pq | Flags::CHECKSEQUENCEVERIFY | Flags::Vault {
        (
            regtest(Some(BONSAI_HEIGHT), Some(VAULT_HEIGHT)),
            VAULT_HEIGHT,
        )
    } else {
        panic!("no height gives the flags {consensus:?}");
    };
    assert_eq!(script_flags(&network, Height(height)), consensus);
    // A row asks for Bonsai only where the network's parameters admit it.
    assert!(
        !flags.contains(Flags::PqBonsai)
            || network.is_pq_feature_active_if(PqFeature::Bonsai, Height(height), |_| true)
    );
    let mut context = ScriptContext::new(network, Height(height), None);
    context.policy_flags = flags & ADDED_FLAGS;
    assert_eq!(context.flags(), flags);
    context
}

fn upgrade(row: &Value) -> NetworkUpgrade {
    match text(row, "branchId") {
        "50515231" => NetworkUpgrade::PqReady,
        "6d5b7a31" => NetworkUpgrade::Vault,
        "59474e30" => NetworkUpgrade::Yugen,
        other => panic!("branch ID {other}"),
    }
}

/// The row's transaction with its scriptSig in input `nIn`, over the row's spent coins, under
/// the row's branch ID.
fn prepared(row: &Value, network: &Network) -> (CachedFfiTransaction, usize) {
    let n_in = usize::try_from(row["nIn"].as_u64().expect("nIn")).expect("small");
    let mut transaction: Transaction = hx(row, "tx").zcash_deserialize_into().expect("parses");
    for (index, input) in transaction.inputs_mut().iter_mut().enumerate() {
        let transparent::Input::PrevOut { unlock_script, .. } = input else {
            panic!("a coinbase input");
        };
        assert!(
            unlock_script.as_raw_bytes().is_empty(),
            "tx has empty scriptSigs"
        );
        if index == n_in {
            *unlock_script = transparent::Script::new(&hx(row, "scriptSig"));
        }
    }
    let spent: Vec<transparent::Output> = row["spent"]
        .as_array()
        .expect("spent")
        .iter()
        .map(|coin| transparent::Output {
            value: Amount::try_from(coin["value"].as_u64().expect("value")).expect("an amount"),
            lock_script: transparent::Script::new(&hx(coin, "script")),
        })
        .collect();
    assert_eq!(spent.len(), transaction.inputs().len());
    let nu = upgrade(row);
    assert_eq!(
        format!(
            "{:08x}",
            u32::from(nu.branch_id_on(network).expect("a branch ID"))
        ),
        text(row, "branchId")
    );
    let cached = CachedFfiTransaction::new_on(network, Arc::new(transaction), Arc::new(spent), nu)
        .expect("a v4 transaction");
    (cached, n_in)
}

/// The result of the row under `flags`, as ycash6 writes it: `ScriptErrorString`'s text, empty
/// for success.
fn result_under(row: &Value, flags: Flags) -> &'static str {
    let context = context_with(flags);
    let (cached, n_in) = prepared(row, &context.network);
    match cached.is_valid_in(n_in, &context) {
        Ok(()) => "",
        Err(error) => {
            assert!(error.is_script_failure(), "{error:?}");
            script_error_string(&error)
        }
    }
}

/// The data pushes of a script, each `OP_1` to `OP_16` as its one byte, up to the first opcode
/// that pushes nothing.
fn pushes(script: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < script.len() {
        let op = script[at];
        at += 1;
        let len = match op {
            0x00 => 0,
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
            _ => break,
        };
        out.push(script[at..at + len].to_vec());
        at += len;
    }
    out
}

/// The hash type at the end of the signature of a scriptSig `sig chunks, count, key chunks,
/// count`; `SIGHASH_ALL` if the scriptSig has no such form.
fn hash_type(script_sig: &[u8]) -> u8 {
    let items = pushes(script_sig);
    let count = |at: usize| match items.get(at).map(Vec::as_slice) {
        Some([n]) => Some(usize::from(*n)),
        _ => None,
    };
    (|| {
        let key_count = items.len().checked_sub(1)?;
        let sig_count = key_count.checked_sub(count(key_count)? + 1)?;
        let last_chunk = sig_count.checked_sub(1)?;
        (count(sig_count)? == sig_count)
            .then(|| items[last_chunk].last().copied())
            .flatten()
    })()
    .unwrap_or(0x01)
}

/// Every row: the digest kogany computes is the row's, and the script verifier gives the row's
/// result under the row's flags.
#[test]
fn every_spend_has_the_result_of_ycash6() {
    let doc = load_pinned("pq_bonsai_vectors.json");
    assert_eq!(doc["scheme"], 3);
    let rows = spends(&doc);
    assert_eq!(rows.len(), 46);

    let (mut accepted, mut texts) = (0, std::collections::BTreeMap::new());
    for row in rows {
        let name = text(row, "name");
        let flags = named_flags(row);
        let context = context_with(flags);
        let (cached, n_in) = prepared(row, &context.network);

        let script_code = cached.all_previous_outputs()[n_in]
            .lock_script
            .as_raw_bytes()
            .to_vec();
        let digest = cached
            .sighasher()
            .sighash_v4_raw(hash_type(&hx(row, "scriptSig")), Some((n_in, script_code)));
        assert_eq!(hex::encode(digest.0), text(row, "digest"), "{name}: digest");

        let result = result_under(row, flags);
        assert_eq!(result, text(row, "result"), "{name}");
        accepted += usize::from(result.is_empty());
        *texts.entry(result).or_insert(0) += 1;
    }
    assert_eq!(accepted, 16);
    // Each way the vectors refuse a spend is reached.
    let refused: Vec<(&str, i32)> = texts.into_iter().filter(|(t, _)| !t.is_empty()).collect();
    assert_eq!(
        refused,
        [
            (MINIMAL_DATA, 2),
            ("More than one OP_CHECKPQSIG in a script evaluation", 1),
            ("OP_CHECKPQSIG key or signature chunking not canonical", 3),
            (
                "OP_CHECKPQSIG key, key hash or signature of the wrong size",
                4
            ),
            (PQ_SCHEME, 2),
            (BAD_OPCODE, 1),
            (
                "Script evaluated without error but finished with a false/empty top stack element",
                16
            ),
            ("Signature hash type missing or not understood", 1),
        ]
    );
}

/// A node without the scheme runs each row without `PQ_BONSAI` (the vectors' README): every row
/// that executes a scheme-3 check is then the scheme error, also the rows the flag accepts.
#[test]
fn without_the_flag_every_executed_scheme_3_check_is_the_scheme_error() {
    let doc = load_pinned("pq_bonsai_vectors.json");
    let (mut with_flag, mut turned, mut kept) = (0, 0, Vec::new());
    for row in spends(&doc) {
        let name = text(row, "name");
        let flags = named_flags(row);
        if !flags.contains(Flags::PqBonsai) {
            // The rows made without the flag keep their result.
            assert!(
                ["not-executed", "bonsai-flag-off", "pqready-flag-off"].contains(&name),
                "{name}"
            );
            continue;
        }
        with_flag += 1;
        let result = result_under(row, flags - Flags::PqBonsai);
        // The scheme the spent script hands to its first `OP_CHECKPQSIG`.
        let n_in = usize::try_from(row["nIn"].as_u64().expect("nIn")).expect("small");
        let scheme = pushes(&hx(&row["spent"][n_in], "script")).swap_remove(1);
        // A check of another scheme does not ask the flag, and a push that is not minimal is
        // refused before the opcode runs.
        if scheme != [3] || text(row, "result") == MINIMAL_DATA {
            assert_eq!(result, text(row, "result"), "{name}");
            kept.push(name);
        } else {
            assert_eq!(result, PQ_SCHEME, "{name}");
            turned += usize::from(text(row, "result").is_empty());
        }
    }
    assert_eq!((with_flag, turned), (43, 15));
    assert_eq!(
        kept,
        [
            "scheme-4",
            "scheme-1-output",
            "scheme-2-output",
            "count-not-minimal-minimaldata",
            "scheme-not-minimal-minimaldata"
        ]
    );
}

/// This build has no Bonsai: with a Bonsai height in the network's parameters the consensus
/// flags never hold `PqBonsai`, a good spend is the scheme error at every height, and a scheme-3
/// script is an ordinary coinbase output.
#[test]
fn this_build_refuses_scheme_3_at_every_height() {
    assert!(!PqFeature::Bonsai.is_built());
    let doc = load_pinned("pq_bonsai_vectors.json");
    let row = spend(&doc, "all-regular");
    let lock_script = transparent::Script::new(&hx(&row["spent"][0], "script"));
    assert!(lock_script.as_raw_bytes().ends_with(&[0x53, 0xc2]));

    let network = regtest(Some(BONSAI_HEIGHT), None);
    for height in [
        PQREADY_HEIGHT - 1,
        PQREADY_HEIGHT,
        BONSAI_HEIGHT - 1,
        BONSAI_HEIGHT,
        BONSAI_HEIGHT + 1,
        u32::MAX,
    ] {
        let at = Height(height);
        assert!(!script_flags(&network, at).contains(Flags::PqBonsai));
        assert!(!network.is_pq_feature_active(PqFeature::Bonsai, at));
        let context = ScriptContext::new(network.clone(), at, None);
        let (cached, n_in) = prepared(row, &network);
        let error = cached
            .is_valid_in(n_in, &context)
            .expect_err("scheme 3 is refused");
        assert_eq!(
            script_error_string(&error),
            if height < PQREADY_HEIGHT {
                BAD_OPCODE
            } else {
                PQ_SCHEME
            },
            "{height}"
        );
        // The relay flags change nothing.
        assert!(cached
            .is_valid_in(n_in, &context.clone().with_standard_policy())
            .is_err());
        assert!(!lock_script.is_pq_coinbase_eligible(&network, at));
        assert!(!network.is_pq_coinbase_scheme_inactive(at, &lock_script));
    }
}

/// Scheme 3 by height, for a build that has Bonsai: refused below the network's Bonsai height,
/// valid from it, and never valid on a network without one.
#[test]
fn scheme_3_follows_the_bonsai_height() {
    let doc = load_pinned("pq_bonsai_vectors.json");
    let row = spend(&doc, "all-regular");
    let built: fn(PqFeature) -> bool = |feature| feature == PqFeature::Bonsai;

    // The flags of a block at `height` in a build with Bonsai (`zakura_script`'s `script_flags`
    // with the switch on).
    let result_at = |network: &Network, height: u32| {
        let at = Height(height);
        let mut context = ScriptContext::new(network.clone(), at, None);
        if network.is_pq_feature_active_if(PqFeature::Bonsai, at, built) {
            context.policy_flags = Flags::PqBonsai;
        }
        let (cached, n_in) = prepared(row, network);
        match cached.is_valid_in(n_in, &context) {
            Ok(()) => "",
            Err(error) => script_error_string(&error),
        }
    };

    let with_height = regtest(Some(BONSAI_HEIGHT), None);
    assert_eq!(result_at(&with_height, PQREADY_HEIGHT - 1), BAD_OPCODE);
    assert_eq!(result_at(&with_height, PQREADY_HEIGHT), PQ_SCHEME);
    assert_eq!(result_at(&with_height, BONSAI_HEIGHT - 1), PQ_SCHEME);
    assert_eq!(result_at(&with_height, BONSAI_HEIGHT), "");
    assert_eq!(result_at(&with_height, BONSAI_HEIGHT + 1), "");
    assert_eq!(result_at(&with_height, u32::MAX), "");

    // The Bonsai height at PQREADY's, as on the fast testnet.
    let at_pqready = regtest(Some(PQREADY_HEIGHT), None);
    assert_eq!(result_at(&at_pqready, PQREADY_HEIGHT - 1), BAD_OPCODE);
    assert_eq!(result_at(&at_pqready, PQREADY_HEIGHT), "");

    let without = regtest(None, None);
    for height in [PQREADY_HEIGHT, BONSAI_HEIGHT, u32::MAX] {
        assert_eq!(result_at(&without, height), PQ_SCHEME, "{height}");
    }
    // Mainnet has no Bonsai height.
    assert_eq!(Network::Mainnet.pq_feature_height(PqFeature::Bonsai), None);
    assert!(!Network::Mainnet.is_pq_feature_active_if(PqFeature::Bonsai, Height(u32::MAX), built));
}

/// The Bonsai flag admits scheme 3 and nothing else: scheme 4 stays unknown with it, and
/// without `Pq` it does not make `OP_CHECKPQSIG` an opcode.
#[test]
fn the_flag_admits_nothing_but_scheme_3() {
    let doc = load_pinned("pq_bonsai_vectors.json");
    let pq = Flags::P2SH | Flags::CHECKLOCKTIMEVERIFY | Flags::Pq | Flags::PqFalcon;
    let row = spend(&doc, "scheme-4");
    for flags in [pq, pq | Flags::PqBonsai] {
        assert_eq!(result_under(row, flags), PQ_SCHEME);
    }

    // Below PQREADY, where no height sets `Pq`.
    let row = spend(&doc, "all-regular");
    let network = regtest(Some(BONSAI_HEIGHT), None);
    let mut context = ScriptContext::new(network.clone(), Height(PQREADY_HEIGHT - 1), None);
    context.policy_flags = Flags::PqBonsai;
    assert_eq!(
        context.flags(),
        Flags::P2SH | Flags::CHECKLOCKTIMEVERIFY | Flags::PqBonsai
    );
    let (cached, n_in) = prepared(row, &network);
    let error = cached
        .is_valid_in(n_in, &context)
        .expect_err("no post-quantum opcode");
    assert_eq!(script_error_string(&error), BAD_OPCODE);
}

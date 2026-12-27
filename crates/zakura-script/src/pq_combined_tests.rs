// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! Shared signatures, Falcon multisig and Bonsai together: the script verdicts of
//! `testdata/yellowback/pq_combined_vectors.json` with ycash6's error texts, with the Bonsai flag
//! and, where a row has `noBonsai`, without it (ycash6 `src/test/pq_combined_tests.cpp`).
//!
//! Shared signatures are built here through [`PQ_FEATURE_BUILT`]; the Bonsai flag is added as the
//! network's Bonsai height would add it, since [`PqFeature::is_built`] still says no.

use std::{path::PathBuf, sync::Arc};

use serde_json::Value;
use sha2::{Digest, Sha256};

use zakura_chain::{
    amount::Amount,
    block::Height,
    parameters::{
        testnet::{self, ConfiguredActivationHeights, RegtestParameters},
        Network, NetworkUpgrade, PqFeature,
    },
    serialization::ZcashDeserializeInto,
    transaction::Transaction,
    transparent,
};
use zcash_script::{
    interpreter::Flags,
    script::{self, Evaluable as _},
};

use super::{pq_share_roles, tests::PQ_FEATURE_BUILT, PqShareRole};
use crate::{script_error_string, CachedFfiTransaction, ScriptContext};

const HEIGHT: u32 = 10;
const SCHEME: &str = "OP_CHECKPQSIG scheme unknown or not active";
const SHARED: &str = "OP_CHECKPQSIG shared signature group not valid";
const EVAL_FALSE: &str =
    "Script evaluated without error but finished with a false/empty top stack element";

/// Restores what the rule asks on this thread.
struct Built(fn(PqFeature) -> bool);

impl Drop for Built {
    fn drop(&mut self) {
        PQ_FEATURE_BUILT.set(self.0);
    }
}

#[must_use]
fn shared_built() -> Built {
    Built(PQ_FEATURE_BUILT.replace(|_| true))
}

/// The vector file, after checking it against `testdata/yellowback/PIN`.
fn vectors() -> Value {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/yellowback");
    let name = "pq_combined_vectors.json";
    let bytes = std::fs::read(dir.join(name)).expect("the pinned vector file is present");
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
    let vectors: Value = serde_json::from_slice(&bytes).expect("JSON");
    assert_eq!(vectors["format"], "ycash-pq-combined-vectors-1");
    vectors
}

fn row<'a>(vectors: &'a Value, name: &str) -> &'a Value {
    vectors["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .find(|case| case["name"] == name)
        .unwrap_or_else(|| panic!("no row {name}"))
}

fn hex_field(value: &Value, key: &str) -> Vec<u8> {
    hex::decode(value[key].as_str().expect("a hex string")).expect("hex")
}

fn strings<'a>(value: &'a Value, key: &str) -> Vec<&'a str> {
    value[key]
        .as_array()
        .expect("an array")
        .iter()
        .map(|item| item.as_str().expect("a string"))
        .collect()
}

/// A configured testnet with PQREADY at `HEIGHT`, where Falcon follows PQREADY, and Vault at the
/// same height if asked.
fn testnet(vault: bool) -> Network {
    testnet::Parameters::build()
        .with_activation_heights(ConfiguredActivationHeights {
            before_overwinter: Some(1),
            overwinter: Some(1),
            sapling: Some(1),
            blossom: Some(1),
            heartwood: Some(1),
            canopy: Some(1),
            pqready: Some(HEIGHT),
            vault: vault.then_some(HEIGHT),
            ..Default::default()
        })
        .expect("a valid schedule")
        .clear_funding_streams()
        .to_network()
        .expect("a valid configured testnet")
}

/// A regtest with PQREADY at `HEIGHT`: no Falcon.
fn regtest_without_falcon() -> Network {
    Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
        overwinter: Some(1),
        sapling: Some(1),
        blossom: Some(1),
        heartwood: Some(1),
        canopy: Some(1),
        pqready: Some(HEIGHT),
        ..Default::default()
    }))
}

/// One row of the file, ready to judge.
struct Row<'a> {
    name: &'a str,
    flags: Vec<&'a str>,
    cached: CachedFfiTransaction,
    transaction: Transaction,
    spent: Vec<transparent::Output>,
}

impl<'a> Row<'a> {
    fn new(case: &'a Value) -> Self {
        let upgrade = match case["branchId"].as_str().expect("a branch id") {
            "50515231" => NetworkUpgrade::PqReady,
            "6d5b7a31" => NetworkUpgrade::Vault,
            "59474e30" => NetworkUpgrade::Yugen,
            other => panic!("branch id {other}"),
        };
        let transaction: Transaction = hex_field(case, "tx")
            .zcash_deserialize_into()
            .expect("the transaction parses");
        let spent: Vec<transparent::Output> = case["spent"]
            .as_array()
            .expect("spent")
            .iter()
            .map(|coin| transparent::Output {
                value: Amount::try_from(coin["value"].as_u64().expect("zatoshi")).expect("valid"),
                lock_script: transparent::Script::new(&hex_field(coin, "script")),
            })
            .collect();
        let cached = CachedFfiTransaction::new_on(
            &testnet(true),
            Arc::new(transaction.clone()),
            Arc::new(spent.clone()),
            upgrade,
        )
        .expect("a v4 transaction");
        Self {
            name: case["name"].as_str().expect("a name"),
            flags: strings(case, "flags"),
            cached,
            transaction,
            spent,
        }
    }

    fn has(&self, flag: &str) -> bool {
        self.flags.contains(&flag)
    }

    /// The context of the row's flags; with `bonsai`, the Bonsai flag where the row has it.
    fn context(&self, bonsai: bool) -> ScriptContext {
        let (network, height) = match (self.has("PQ"), self.has("PQ_FALCON"), self.has("VAULT")) {
            (false, _, false) => (testnet(false), HEIGHT - 1),
            (true, false, false) => (regtest_without_falcon(), HEIGHT),
            (true, true, vault) => (testnet(vault), HEIGHT),
            other => panic!("{}: flags {other:?}", self.name),
        };
        let mut context = ScriptContext::new(network, Height(height), None);
        if self.has("STRICTENC") {
            context.policy_flags |= Flags::StrictEnc;
        }
        let with_bonsai = bonsai && self.has("PQ_BONSAI");
        if with_bonsai {
            context.policy_flags |= Flags::PqBonsai;
        }
        let named = self.flags.iter().fold(Flags::empty(), |flags, name| {
            flags
                | match *name {
                    "P2SH" => Flags::P2SH,
                    "CHECKLOCKTIMEVERIFY" => Flags::CHECKLOCKTIMEVERIFY,
                    "CHECKSEQUENCEVERIFY" => Flags::CHECKSEQUENCEVERIFY,
                    "VAULT" => Flags::Vault,
                    "PQ" => Flags::Pq,
                    "PQ_FALCON" => Flags::PqFalcon,
                    "PQ_BONSAI" if with_bonsai => Flags::PqBonsai,
                    "PQ_BONSAI" => Flags::empty(),
                    "STRICTENC" => Flags::StrictEnc,
                    other => panic!("flag {other}"),
                }
        });
        // A row without PQ keeps PQ_FALCON as a name only: no network has Falcon without PQREADY.
        let named = if self.has("PQ") {
            named
        } else {
            named - Flags::PqFalcon
        };
        assert_eq!(context.flags(), named, "{}", self.name);
        context
    }

    /// ycashd's `ScriptErrorString` of every input, empty for success.
    fn verdicts(&self, bonsai: bool) -> Vec<&'static str> {
        let context = self.context(bonsai);
        (0..self.cached.inputs().len())
            .map(|index| {
                self.cached
                    .is_valid_in(index, &context)
                    .map_or_else(|error| script_error_string(&error), |()| "")
            })
            .collect()
    }

    /// The row's `isStandardTx` as far as the scripts decide it: `scriptsig-not-pushonly` where
    /// a scriptSig is not push-only, else no objection. The whole of `IsStandardTx` is replayed in
    /// `zakura-consensus` (`pq_shared_standard/tests.rs`).
    fn script_sig_standardness(&self) -> Option<&'static str> {
        self.transaction
            .inputs()
            .iter()
            .any(|input| match input {
                transparent::Input::PrevOut { unlock_script, .. } => {
                    !script::Code(unlock_script.as_raw_bytes().to_vec()).is_push_only()
                }
                transparent::Input::Coinbase { .. } => false,
            })
            .then_some("scriptsig-not-pushonly")
    }

    /// The row's `saplingNoDeposit` from the height on: refused where the transaction's Sapling
    /// value balance is negative, so that value enters the Sapling pool.
    fn sapling_no_deposit(&self) -> &'static str {
        let balance: i64 = self
            .transaction
            .sapling_value_balance()
            .sapling_amount()
            .into();
        if balance < 0 {
            "bad-txns-sapling-no-deposit"
        } else {
            ""
        }
    }

    fn roles(&self) -> Vec<&'static str> {
        pq_share_roles(&self.transaction, &self.spent)
            .unwrap_or_else(|| vec![PqShareRole::None; self.spent.len()])
            .into_iter()
            .map(|role| match role {
                PqShareRole::None => "NONE",
                PqShareRole::Leader => "LEADER",
                PqShareRole::Member => "MEMBER",
            })
            .collect()
    }
}

/// Every row whose verdict is the scripts': the inputs, the roles, for a script refusal valid,
/// the `isStandardTx` and `saplingNoDeposit` of the rows that have them, and no scriptSig objection
/// to a valid row without `isStandardTx`. Rows with a set-signed vault need the chain's signer sets and are left to the vault
/// tests.
#[test]
fn script_verdicts() {
    let _built = shared_built();
    let vectors = vectors();
    let cases = vectors["cases"].as_array().expect("cases");
    assert_eq!(cases.len(), 124);
    let (mut judged, mut without_bonsai, mut standard_tx, mut no_deposit) = (0, 0, 0, 0);
    let mut wrong = Vec::new();
    for case in cases {
        if case.get("sets").is_some() {
            continue;
        }
        let row = Row::new(case);
        let got = row.verdicts(true);
        if got != strings(case, "inputs") {
            wrong.push(format!("{}: inputs {got:?}", row.name));
        }
        if row.roles() != strings(case, "roles") {
            wrong.push(format!("{}: roles {:?}", row.name, row.roles()));
        }
        if case["reasonClass"] != "transaction"
            && got.iter().all(|error| error.is_empty())
                != (case["valid"].as_bool().expect("valid") || case["reasonClass"] == "policy")
        {
            wrong.push(format!("{}: valid", row.name));
        }
        judged += 1;
        if let Some(want) = case.get("isStandardTx") {
            let got = row.script_sig_standardness();
            if got != Some(want.as_str().expect("isStandardTx: a reason")) {
                wrong.push(format!("{}: isStandardTx {got:?}", row.name));
            }
            standard_tx += 1;
        } else if case["valid"] == true && row.script_sig_standardness().is_some() {
            // Without the field `IsStandardTx` has no objection to a valid row.
            wrong.push(format!("{}: isStandardTx objects", row.name));
        }
        if let Some(want) = case.get("saplingNoDeposit") {
            let got = row.sapling_no_deposit();
            if got != want.as_str().expect("saplingNoDeposit: a reason") {
                wrong.push(format!("{}: saplingNoDeposit {got:?}", row.name));
            }
            no_deposit += 1;
        }
        if let Some(no_bonsai) = case.get("noBonsai") {
            let got = row.verdicts(false);
            if got != strings(no_bonsai, "inputs") {
                wrong.push(format!("{} without PQ_BONSAI: inputs {got:?}", row.name));
            }
            without_bonsai += 1;
        }
    }
    assert!(
        wrong.is_empty(),
        "{} wrong:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    assert_eq!(
        (judged, without_bonsai, standard_tx, no_deposit),
        (120, 56, 1, 8)
    );
}

/// The ruling in so many words: a scheme-3 group, leader plus member, verifies from the Bonsai
/// height and is refused without the flag.
#[test]
fn bonsai_group() {
    let _built = shared_built();
    let vectors = vectors();
    let group = Row::new(row(&vectors, "a Bonsai group"));
    assert_eq!(group.roles(), ["LEADER", "MEMBER"]);
    assert_eq!(group.verdicts(true), ["", ""]);
    assert_eq!(group.verdicts(false), [SCHEME, ""]);

    let ten = Row::new(row(&vectors, "a group of ten Bonsai coins"));
    assert_eq!(ten.verdicts(true), [""; 10]);
    assert_eq!(ten.verdicts(false)[0], SCHEME);
}

/// Mixed scheme 2 and scheme 3 (shared-signatures.md §2): a group is the coins of one script, so
/// a Falcon group and a Bonsai group sit side by side, each with its own leader, and an empty coin
/// of the other scheme joins neither.
#[test]
fn mixed_falcon_and_bonsai() {
    let _built = shared_built();
    let vectors = vectors();
    let both = Row::new(row(&vectors, "a Falcon group and a Bonsai group"));
    assert_eq!(both.verdicts(true), [""; 4]);
    assert_eq!(
        both.verdicts(false)
            .iter()
            .filter(|e| **e == SCHEME)
            .count(),
        1
    );
    for (name, want) in [
        (
            "a Falcon leader and an empty Bonsai coin",
            vec![EVAL_FALSE, SHARED],
        ),
        (
            "a Bonsai leader and an empty Falcon coin",
            vec![EVAL_FALSE, SHARED],
        ),
        (
            "a Falcon group and an empty Bonsai coin",
            vec!["", SHARED, ""],
        ),
    ] {
        assert_eq!(Row::new(row(&vectors, name)).verdicts(true), want, "{name}");
    }
}

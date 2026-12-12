//! kogany W3-c: the Ycash script context through the real verifier
//! ([`CachedFfiTransaction::is_valid_in`]).
//!
//! - the height-dependent flags, independent of the transaction version;
//! - `vault_vectors.json` `ownerSpends[]` (post-quantum owner spends, selectors 2 and 3) and
//!   `spends[]` (the set-signed unlock and cancel), with a set-state snapshot built from the
//!   vectors' `SET_CREATE` body and keys (ycash6 `src/test/vault_vectors_tests.cpp`
//!   `pq_owner_spends`, `template_spends`);
//! - `pq_vectors.json` `spends[]` through the Ycash checker and `kogany_pq::verify`;
//! - `OP_CHECKSEQUENCEVERIFY` through the checker from the input's `nSequence`.
//!
//! The vector files are checked against `testdata/yellowback/PIN` first; kogany never edits or
//! generates them (plan §4.2 rule 4).

use std::{path::PathBuf, sync::Arc};

use serde_json::Value;
use sha2::{Digest, Sha256};

use kogany_vault::{
    act::{self, ActBody, SetCreateBody},
    state::{MemberRecord, MemberStatus, SetRecord, SetState},
    Hash32, PubKeyBytes,
};
use zakura_chain::{
    amount::{Amount, NonNegative},
    block::Height,
    parameters::{
        testnet::{self, ConfiguredActivationHeights, RegtestParameters},
        Network, NetworkUpgrade,
    },
    serialization::ZcashDeserializeInto,
    transaction::Transaction,
    transparent,
};
use zcash_script::{
    interpreter::{self, CallbackTransactionSignatureChecker, Flags},
    script,
};

use crate::{
    is_pq_falcon_active, pq_falcon_height, script_flags, CachedFfiTransaction, Error,
    ScriptContext, VaultStateSnapshot, YcashSignatureChecker,
};

/// The Vault height of the test networks.
const VAULT_HEIGHT: u32 = 10;
/// The spending height of the vector spends (above `VAULT_HEIGHT`).
const SPEND_HEIGHT: u32 = 2_000;

// ---- the pinned vectors -------------------------------------------------------------------

/// Loads `testdata/yellowback/<name>` after checking its SHA-256 against `PIN`.
fn load_pinned(name: &str) -> Value {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/yellowback");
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
        .unwrap_or_else(|| panic!("{name} is pinned in PIN"));
    assert_eq!(
        hex::encode(Sha256::digest(&bytes)),
        want,
        "{name} differs from its PIN"
    );
    serde_json::from_slice(&bytes).expect("the pinned vector file is JSON")
}

fn hex_field(value: &Value, key: &str) -> Vec<u8> {
    hex::decode(
        value[key]
            .as_str()
            .unwrap_or_else(|| panic!("{key} is a hex string")),
    )
    .unwrap_or_else(|_| panic!("{key} is valid hex"))
}

fn int_field(value: &Value, key: &str) -> u64 {
    value[key]
        .as_u64()
        .unwrap_or_else(|| panic!("{key} is an integer"))
}

fn name_of(value: &Value) -> &str {
    value["name"].as_str().unwrap_or("?")
}

fn hash32(value: &Value, key: &str) -> Hash32 {
    Hash32::from_slice(&hex_field(value, key)).expect("a 32-byte id")
}

/// The compressed public key of the vectors' key `label`.
fn key(vectors: &Value, label: &str) -> PubKeyBytes {
    let entry = vectors["keys"]
        .as_array()
        .expect("keys is an array")
        .iter()
        .find(|k| k["label"] == label)
        .unwrap_or_else(|| panic!("key {label} is in the vectors"));
    PubKeyBytes::from_slice(&hex_field(entry, "pubkey")).expect("a 33-byte key")
}

/// The vectors' `set-create` act body.
fn set_create_body(vectors: &Value) -> SetCreateBody {
    let create = vectors["acts"]
        .as_array()
        .expect("acts is an array")
        .iter()
        .find(|a| a["name"] == "set-create")
        .expect("the vectors carry a set-create act");
    match act::decode_payload(&hex_field(create, "payload")) {
        Ok(ActBody::Create(body)) => body,
        other => panic!("set-create decodes as a SET_CREATE body: {other:?}"),
    }
}

// ---- networks and contexts ----------------------------------------------------------------

/// A configured (non-regtest) testnet with Vault at `VAULT_HEIGHT`: Falcon follows Vault there,
/// as on Ycash mainnet and testnet (`pqFalconHeight = 0`).
fn vault_testnet() -> Network {
    testnet::Parameters::build()
        .with_activation_heights(ConfiguredActivationHeights {
            before_overwinter: Some(1),
            overwinter: Some(1),
            sapling: Some(1),
            blossom: Some(1),
            heartwood: Some(1),
            canopy: Some(1),
            pqready: Some(VAULT_HEIGHT),
            vault: Some(VAULT_HEIGHT),
            ..Default::default()
        })
        .expect("a valid Vault schedule")
        .clear_funding_streams()
        .to_network()
        .expect("a valid configured testnet")
}

/// A regtest with Vault at `VAULT_HEIGHT`: no Falcon (ycash6's regtest default).
fn vault_regtest() -> Network {
    Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
        vault: Some(VAULT_HEIGHT),
        overwinter: Some(1),
        sapling: Some(1),
        blossom: Some(1),
        heartwood: Some(1),
        canopy: Some(1),
        ..Default::default()
    }))
}

/// A regtest with Vault at `VAULT_HEIGHT` and a Falcon height (ycashd's `-pqfalconheight=<h>`,
/// `-pqfalcon=1` for 0): the `activation_heights.pq_falcon_height` key (W3-c finding F-1).
fn vault_regtest_with_falcon(pq_falcon: u32) -> Network {
    Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
        vault: Some(VAULT_HEIGHT),
        pq_falcon: Some(pq_falcon),
        overwinter: Some(1),
        sapling: Some(1),
        blossom: Some(1),
        heartwood: Some(1),
        canopy: Some(1),
        ..Default::default()
    }))
}

fn context(network: &Network, height: u32, state: Option<SetState>) -> ScriptContext {
    ScriptContext::new(
        network.clone(),
        Height(height),
        state.map(|s| Arc::new(s) as VaultStateSnapshot),
    )
}

/// The vector spend's transaction, prepared as the transaction verifier prepares it: every
/// input's spent output is `(amount, scriptCode)` (the C++ test's `CTxOut(amount, code)`), under
/// the upgrade current at `SPEND_HEIGHT`.
fn prepared(spend: &Value, network: &Network, amount_delta: u64) -> CachedFfiTransaction {
    let transaction: Arc<Transaction> = hex_field(spend, "tx")
        .zcash_deserialize_into()
        .expect("the vector transaction parses");
    let amount: Amount<NonNegative> =
        Amount::try_from(int_field(spend, "amount") + amount_delta).expect("a valid amount");
    let lock_script = transparent::Script::new(&hex_field(spend, "scriptCode"));
    let outputs = (0..transaction.inputs().len())
        .map(|_| transparent::Output {
            value: amount,
            lock_script: lock_script.clone(),
        })
        .collect();
    let nu = NetworkUpgrade::current(network, Height(SPEND_HEIGHT));
    assert_eq!(
        nu,
        NetworkUpgrade::Vault,
        "the spends are verified under Vault"
    );
    CachedFfiTransaction::new(transaction, Arc::new(outputs), nu)
        .expect("a v4 transaction is valid under Vault")
}

fn n_in(spend: &Value) -> usize {
    usize::try_from(int_field(spend, "nIn")).expect("a small input index")
}

/// The interpreter error of a failed verification.
fn interpreter_error(result: Result<(), Error>) -> Option<interpreter::Error> {
    match result {
        Err(Error::Interpreter {
            error: script::Error::Interpreter(_, error),
            ..
        }) => Some(error),
        _ => None,
    }
}

// ---- the set state --------------------------------------------------------------------------

/// A member record that is current and live at `SPEND_HEIGHT`.
fn live_member(join_height: i64) -> MemberRecord {
    MemberRecord {
        join_height,
        last_act: i64::from(SPEND_HEIGHT),
        status: MemberStatus::Active,
        ..Default::default()
    }
}

/// The set state the vector spends were signed against: the unlock set `spends[0].setId` with
/// `member-0` and `member-1` (unlock threshold 2), the cancel set `spends[1].setId` with
/// `member-2` (cancel threshold 1); both from the vectors' `SET_CREATE` body, matured and live
/// at `SPEND_HEIGHT`.
struct VectorSets {
    unlock_set: Hash32,
    cancel_set: Hash32,
    body: SetCreateBody,
    members: [PubKeyBytes; 3],
}

impl VectorSets {
    fn new(vectors: &Value) -> Self {
        let spends = vectors["spends"].as_array().expect("spends is an array");
        let unlock = spends
            .iter()
            .find(|s| s["name"] == "unlock")
            .expect("an unlock spend");
        let cancel = spends
            .iter()
            .find(|s| s["name"] == "cancel")
            .expect("a cancel spend");
        assert_eq!(int_field(unlock, "role"), 1);
        assert_eq!(int_field(cancel, "role"), 2);
        Self {
            unlock_set: hash32(unlock, "setId"),
            cancel_set: hash32(cancel, "setId"),
            body: set_create_body(vectors),
            members: [
                key(vectors, "member-0"),
                key(vectors, "member-1"),
                key(vectors, "member-2"),
            ],
        }
    }

    /// The state, with the unlock threshold `unlock_threshold` and every member joined at
    /// `join_height`.
    fn state_with(&self, unlock_threshold: u8, join_height: i64) -> SetState {
        let mut state = SetState::new();
        let mut unlock = self.body;
        unlock.unlock_threshold = unlock_threshold;
        unlock.cancel_threshold = 1;
        let mut cancel = self.body;
        cancel.unlock_threshold = 1;
        cancel.cancel_threshold = 1;
        state
            .sets
            .insert(self.unlock_set, SetRecord::new(unlock, 0));
        state
            .sets
            .insert(self.cancel_set, SetRecord::new(cancel, 0));
        let [m0, m1, m2] = self.members;
        for m in [m0, m1] {
            state
                .members
                .insert((self.unlock_set, m), live_member(join_height));
        }
        state
            .members
            .insert((self.cancel_set, m2), live_member(join_height));
        state
    }

    fn state(&self) -> SetState {
        self.state_with(2, 0)
    }
}

// ---- flags ----------------------------------------------------------------------------------

#[test]
fn flags_follow_the_height_never_the_version() {
    let base = Flags::P2SH | Flags::CHECKLOCKTIMEVERIFY;
    let vault = base | Flags::Pq | Flags::CHECKSEQUENCEVERIFY | Flags::Vault;

    // Zcash networks never schedule Vault: upstream's constant at every height.
    for network in [Network::Mainnet, Network::new_regtest(Default::default())] {
        for height in [0, 1, VAULT_HEIGHT, 1_046_400, 3_000_000, Height::MAX.0] {
            assert_eq!(
                script_flags(&network, Height(height)),
                base,
                "{network} {height}"
            );
        }
    }

    // Regtest with Vault: CSV and the vault opcodes from the Vault height, no Falcon.
    let regtest = vault_regtest();
    assert_eq!(pq_falcon_height(&regtest), None);
    assert_eq!(script_flags(&regtest, Height(VAULT_HEIGHT - 1)), base);
    assert_eq!(script_flags(&regtest, Height(VAULT_HEIGHT)), vault);
    assert_eq!(script_flags(&regtest, Height(SPEND_HEIGHT)), vault);
    assert!(!is_pq_falcon_active(&regtest, Height(SPEND_HEIGHT)));

    // Elsewhere Falcon follows Vault exactly (pqFalconHeight 0).
    let testnet = vault_testnet();
    assert_eq!(pq_falcon_height(&testnet), Some(Height(0)));
    assert_eq!(script_flags(&testnet, Height(VAULT_HEIGHT - 1)), base);
    assert!(!is_pq_falcon_active(&testnet, Height(VAULT_HEIGHT - 1)));
    assert_eq!(
        script_flags(&testnet, Height(VAULT_HEIGHT)),
        vault | Flags::PqFalcon
    );

    // The context's flags are the same function: no input of it is the transaction.
    assert_eq!(
        context(&testnet, VAULT_HEIGHT, None).flags(),
        vault | Flags::PqFalcon
    );
}

/// W3-c finding F-1: Regtest takes a Falcon height, and `IsPQFalconActive` stays "Vault active
/// and the height at or above it" (ycash6 `chainparams.cpp` `SetRegTestPqFalconHeight`).
#[test]
fn regtest_falcon_height_is_configurable() {
    let base = Flags::P2SH | Flags::CHECKLOCKTIMEVERIFY;
    let vault = base | Flags::Pq | Flags::CHECKSEQUENCEVERIFY | Flags::Vault;

    // -pqfalcon=1 (height 0): Falcon follows Vault exactly, as on mainnet and testnet.
    let falcon0 = vault_regtest_with_falcon(0);
    assert!(
        falcon0.is_regtest(),
        "a Falcon height keeps the network Regtest"
    );
    assert_eq!(pq_falcon_height(&falcon0), Some(Height(0)));
    assert_eq!(script_flags(&falcon0, Height(VAULT_HEIGHT - 1)), base);
    assert!(!is_pq_falcon_active(&falcon0, Height(VAULT_HEIGHT - 1)));
    assert_eq!(
        script_flags(&falcon0, Height(VAULT_HEIGHT)),
        vault | Flags::PqFalcon
    );

    // -pqfalconheight=<Vault+5>: Vault without Falcon below it, both from it.
    let falcon5 = vault_regtest_with_falcon(VAULT_HEIGHT + 5);
    assert_eq!(pq_falcon_height(&falcon5), Some(Height(VAULT_HEIGHT + 5)));
    assert_eq!(script_flags(&falcon5, Height(VAULT_HEIGHT + 4)), vault);
    assert!(!is_pq_falcon_active(&falcon5, Height(VAULT_HEIGHT + 4)));
    assert_eq!(
        script_flags(&falcon5, Height(VAULT_HEIGHT + 5)),
        vault | Flags::PqFalcon
    );

    // A Falcon height below an unscheduled (or later) Vault activates nothing on its own.
    let no_vault = Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
        pq_falcon: Some(0),
        ..Default::default()
    }));
    assert!(!is_pq_falcon_active(&no_vault, Height(SPEND_HEIGHT)));
    assert_eq!(script_flags(&no_vault, Height(SPEND_HEIGHT)), base);
    let falcon_before_vault = vault_regtest_with_falcon(VAULT_HEIGHT - 5);
    assert!(!is_pq_falcon_active(
        &falcon_before_vault,
        Height(VAULT_HEIGHT - 1)
    ));
    assert!(is_pq_falcon_active(
        &falcon_before_vault,
        Height(VAULT_HEIGHT)
    ));
}

// ---- ownerSpends[]: post-quantum owners -----------------------------------------------------

#[test]
fn vault_vectors_owner_spends_through_the_verifier() {
    let vectors = load_pinned("vault_vectors.json");
    let sets = VectorSets::new(&vectors);
    let testnet = vault_testnet();
    let regtest = vault_regtest();
    let spends = vectors["ownerSpends"].as_array().expect("ownerSpends");
    let (mut by_script, mut released, mut falcon) = (0, 0, 0);

    for spend in spends {
        let name = name_of(spend);
        let tx = prepared(spend, &testnet, 0);
        let input = n_in(spend);
        let is_falcon = name.contains("falcon");

        match spend["verify"].as_str() {
            // Selector 2, the OWNER branch: OP_CHECKPQSIG over the ZIP-243 SIGHASH_ALL digest.
            Some("script") => {
                by_script += 1;
                for state in [None, Some(SetState::new()), Some(sets.state())] {
                    assert_eq!(
                        tx.is_valid_in(input, &context(&testnet, SPEND_HEIGHT, state)),
                        Ok(()),
                        "{name}: the owner spend verifies"
                    );
                }
                // A different amount changes the digest: the signature no longer verifies.
                let wrong = prepared(spend, &testnet, 1);
                assert!(
                    wrong
                        .is_valid_in(input, &context(&testnet, SPEND_HEIGHT, None))
                        .is_err(),
                    "{name}: the digest commits to the amount"
                );
                if is_falcon {
                    falcon += 1;
                    // Without Falcon (regtest's default) scheme 0x02 is refused.
                    assert_eq!(
                        interpreter_error(
                            tx.is_valid_in(input, &context(&regtest, SPEND_HEIGHT, None))
                        ),
                        Some(interpreter::Error::PqScheme),
                        "{name}"
                    );
                } else {
                    assert_eq!(
                        tx.is_valid_in(input, &context(&regtest, SPEND_HEIGHT, None)),
                        Ok(()),
                        "{name}: SLH-DSA needs no Falcon flag"
                    );
                }
            }
            // Selector 3, OWNER-RELEASED: OP_CHECKSETDORMANT reads the snapshot.
            Some("signature") => {
                released += 1;
                // An unknown set is released (§15.4): the owner may spend.
                assert_eq!(
                    tx.is_valid_in(
                        input,
                        &context(&testnet, SPEND_HEIGHT, Some(SetState::new()))
                    ),
                    Ok(()),
                    "{name}: released when the set is unknown"
                );
                // A live set holds the output.
                assert!(
                    tx.is_valid_in(input, &context(&testnet, SPEND_HEIGHT, Some(sets.state())))
                        .is_err(),
                    "{name}: a live set is not released"
                );
                // A dormant one (no member acted within the liveness window) releases it.
                let dormant_at = i64::from(SPEND_HEIGHT) + i64::from(sets.body.liveness_window) + 1;
                let dormant_height = u32::try_from(dormant_at).expect("a small height");
                assert_eq!(
                    tx.is_valid_in(
                        input,
                        &context(&testnet, dormant_height, Some(sets.state()))
                    ),
                    Ok(()),
                    "{name}: released once the set is dormant"
                );
                // No snapshot: never released (fail closed).
                assert!(
                    tx.is_valid_in(input, &context(&testnet, SPEND_HEIGHT, None))
                        .is_err(),
                    "{name}: no snapshot, not released"
                );
            }
            other => panic!("{name}: unknown verify kind {other:?}"),
        }

        // Before the upgrade (no Vault flag) 0xc0..0xc2 are bad opcodes.
        assert_eq!(
            interpreter_error(tx.is_valid_in(
                input,
                &context(&testnet, VAULT_HEIGHT - 1, Some(SetState::new()))
            )),
            Some(interpreter::Error::BadOpcode),
            "{name}: a bad opcode before Vault"
        );
        // So does upstream's context-free entry point.
        assert!(tx.is_valid(input).is_err(), "{name}");
    }
    assert_eq!(
        (by_script, released, falcon),
        (2, 2, 1),
        "two owner-branch spends (one Falcon) and two released spends"
    );
}

/// W3-c finding F-1: a Vault regtest with Falcon at Vault+5 (`-pqfalconheight`) accepts the
/// vectors' Falcon owner spend at Vault+5 and refuses it at Vault+4; `-pqfalcon=1` accepts it at
/// the Vault height. The SLH-DSA owner spend is unaffected.
#[test]
fn vault_vectors_falcon_owner_spend_on_a_falcon_regtest() {
    let vectors = load_pinned("vault_vectors.json");
    let falcon5 = vault_regtest_with_falcon(VAULT_HEIGHT + 5);
    let falcon0 = vault_regtest_with_falcon(0);
    let mut seen = 0;

    for spend in vectors["ownerSpends"].as_array().expect("ownerSpends") {
        if spend["verify"].as_str() != Some("script") {
            continue;
        }
        let name = name_of(spend);
        let tx = prepared(spend, &falcon5, 0);
        let input = n_in(spend);
        if name.contains("falcon") {
            seen += 1;
            assert_eq!(
                tx.is_valid_in(input, &context(&falcon5, VAULT_HEIGHT + 5, None)),
                Ok(()),
                "{name}: accepted at the Falcon height"
            );
            assert_eq!(
                interpreter_error(
                    tx.is_valid_in(input, &context(&falcon5, VAULT_HEIGHT + 4, None))
                ),
                Some(interpreter::Error::PqScheme),
                "{name}: refused one block below the Falcon height"
            );
            assert_eq!(
                tx.is_valid_in(input, &context(&falcon0, VAULT_HEIGHT, None)),
                Ok(()),
                "{name}: -pqfalcon=1 accepts it from the Vault height"
            );
        } else {
            for height in [VAULT_HEIGHT + 4, VAULT_HEIGHT + 5] {
                assert_eq!(
                    tx.is_valid_in(input, &context(&falcon5, height, None)),
                    Ok(()),
                    "{name}: SLH-DSA needs no Falcon flag ({height})"
                );
            }
        }
    }
    assert_eq!(seen, 1, "the vectors carry one Falcon owner spend");
}

// ---- spends[]: set-signed unlock and cancel -------------------------------------------------

#[test]
fn vault_vectors_set_spends_through_the_verifier() {
    let vectors = load_pinned("vault_vectors.json");
    let sets = VectorSets::new(&vectors);
    let testnet = vault_testnet();
    let regtest = vault_regtest();
    let spends = vectors["spends"].as_array().expect("spends");
    assert_eq!(spends.len(), 2, "an unlock and a cancel");

    for spend in spends {
        let name = name_of(spend);
        let tx = prepared(spend, &testnet, 0);
        let input = n_in(spend);
        let is_unlock = name == "unlock";

        // The vectors' set state: both signatures (or the one) recover to current members.
        for network in [&testnet, &regtest] {
            assert_eq!(
                tx.is_valid_in(input, &context(network, SPEND_HEIGHT, Some(sets.state()))),
                Ok(()),
                "{name}: the set-signed spend verifies"
            );
        }

        let fails = |state: Option<SetState>, height: u32, why: &str| {
            assert_eq!(
                interpreter_error(tx.is_valid_in(input, &context(&testnet, height, state))),
                Some(interpreter::Error::SetSig),
                "{name}: {why}"
            );
        };
        fails(None, SPEND_HEIGHT, "no snapshot: no threshold");
        // The set signature commits to this input's amount (ZIP-243, ALL | ANYONECANPAY).
        assert_eq!(
            interpreter_error(
                prepared(spend, &testnet, 1)
                    .is_valid_in(input, &context(&testnet, SPEND_HEIGHT, Some(sets.state())))
            ),
            Some(interpreter::Error::SetSig),
            "{name}: another amount"
        );
        fails(Some(SetState::new()), SPEND_HEIGHT, "an unknown set");
        // The members joined, but their seats are not matured at the spending height.
        let unmatured = i64::from(SPEND_HEIGHT) - i64::from(sets.body.maturity) + 1;
        fails(
            Some(sets.state_with(2, unmatured)),
            SPEND_HEIGHT,
            "seats not matured",
        );
        // A member that left no longer signs for the set.
        let mut removed = sets.state();
        for record in removed.members.values_mut() {
            record.status = MemberStatus::Removed;
        }
        fails(Some(removed), SPEND_HEIGHT, "members removed");
        if is_unlock {
            // A higher threshold needs more signatures than the stack holds before the
            // selector, or fewer recovered members than required.
            fails(Some(sets.state_with(3, 0)), SPEND_HEIGHT, "threshold 3");
            // A threshold of 1 takes one signature and leaves the other: the second signature
            // alone is checked, and it is by member-1 over the right message, so the spend
            // succeeds with one fewer required signature — the threshold is the set's.
            assert_eq!(
                tx.is_valid_in(
                    input,
                    &context(&testnet, SPEND_HEIGHT, Some(sets.state_with(1, 0)))
                ),
                Ok(()),
                "{name}: threshold 1 consumes the top signature"
            );
        }

        // Before Vault, OP_CHECKSETSIG is a bad opcode.
        assert_eq!(
            interpreter_error(tx.is_valid_in(
                input,
                &context(&testnet, VAULT_HEIGHT - 1, Some(sets.state()))
            )),
            Some(interpreter::Error::BadOpcode),
            "{name}"
        );
    }
}

// ---- pq_vectors.json spends -----------------------------------------------------------------

/// The `pq_vectors` spends sign the key entry's 32-byte `msg`, not a transaction digest, so they
/// run through the Ycash checker with a sighash callback that returns that message (the C++ test
/// does the same with its mock checker). The verification itself is `kogany_pq::verify`.
#[test]
fn pq_vectors_spends_through_the_ycash_checker() {
    let pq = load_pinned("pq_vectors.json");
    let vault = load_pinned("vault_vectors.json");
    // Any transaction with a transparent input: the checker reads only its input's fields.
    let transaction: Transaction = hex_field(&vault["ownerSpends"][0], "tx")
        .zcash_deserialize_into()
        .expect("the vector transaction parses");
    let keys = pq["keys"].as_array().expect("keys");
    let spends = pq["spends"].as_array().expect("spends");
    assert!(!spends.is_empty());
    let testnet = vault_testnet();
    let regtest = vault_regtest();
    let mut schemes = Vec::new();

    for spend in spends {
        let scheme = u8::try_from(int_field(spend, "scheme")).expect("a scheme byte");
        let key = &keys[usize::try_from(int_field(spend, "key")).expect("a key index")];
        let msg: [u8; 32] = hex_field(key, "msg").try_into().expect("a 32-byte message");
        let raw = script::Raw::from_raw_parts(
            hex_field(spend, "scriptSig"),
            hex_field(spend, "scriptPubKey"),
        );
        let eval = |network: &Network, msg: [u8; 32]| {
            let sighash = move |_: &script::Code, _: &zcash_script::signature::HashType| Some(msg);
            let base = CallbackTransactionSignatureChecker {
                sighash: &sighash,
                lock_time: 0,
                is_final: true,
            };
            let ctx = context(network, SPEND_HEIGHT, None);
            let checker = YcashSignatureChecker::new(base, &transaction, 0, &ctx)
                .expect("input 0 spends a prevout");
            raw.eval(ctx.flags(), &checker)
        };

        assert_eq!(eval(&testnet, msg), Ok(true), "scheme {scheme}: verifies");
        let mut other = msg;
        other[0] ^= 1;
        assert_eq!(
            eval(&testnet, other),
            Ok(false),
            "scheme {scheme}: another message pushes false"
        );
        let without_falcon = eval(&regtest, msg);
        if scheme == zcash_script::vault::pq::SCHEME_FN_DSA_512 {
            assert!(
                matches!(
                    without_falcon,
                    Err((
                        _,
                        script::Error::Interpreter(_, interpreter::Error::PqScheme)
                    ))
                ),
                "scheme {scheme}: refused without Falcon: {without_falcon:?}"
            );
        } else {
            assert_eq!(without_falcon, Ok(true), "scheme {scheme}");
        }
        schemes.push(scheme);
    }
    schemes.sort_unstable();
    schemes.dedup();
    assert_eq!(schemes, [1, 2], "both schemes are exercised");
}

// ---- PQREADY before Vault -------------------------------------------------------------------

/// The PQREADY height of the split test networks; Vault follows `gap` blocks later.
const PQREADY_HEIGHT: u32 = 10;

/// A configured (non-regtest) testnet with PQREADY at `PQREADY_HEIGHT` and, if `gap` is given,
/// Vault `gap` blocks above it. Falcon follows PQREADY there (`pqFalconHeight = 0`).
fn split_testnet(gap: Option<u32>) -> Network {
    testnet::Parameters::build()
        .with_activation_heights(ConfiguredActivationHeights {
            before_overwinter: Some(1),
            overwinter: Some(1),
            sapling: Some(1),
            blossom: Some(1),
            heartwood: Some(1),
            canopy: Some(1),
            pqready: Some(PQREADY_HEIGHT),
            vault: gap.map(|gap| PQREADY_HEIGHT + gap),
            ..Default::default()
        })
        .expect("a valid PQREADY schedule")
        .clear_funding_streams()
        .to_network()
        .expect("a valid configured testnet")
}

/// The flags of each epoch: nothing new before PQREADY, the post-quantum flags alone between
/// PQREADY and Vault, the union from Vault. A shared height is the union at once, and a Vault
/// without a PQREADY key reads PQREADY as active from Vault's height.
#[test]
fn flags_split_between_pqready_and_vault() {
    let base = Flags::P2SH | Flags::CHECKLOCKTIMEVERIFY;
    let pq = base | Flags::Pq | Flags::PqFalcon;
    let vault = pq | Flags::CHECKSEQUENCEVERIFY | Flags::Vault;

    for gap in [1, 10] {
        let network = split_testnet(Some(gap));
        let vault_height = PQREADY_HEIGHT + gap;
        assert_eq!(script_flags(&network, Height(PQREADY_HEIGHT - 1)), base);
        assert!(!is_pq_falcon_active(&network, Height(PQREADY_HEIGHT - 1)));
        for height in PQREADY_HEIGHT..vault_height {
            assert_eq!(script_flags(&network, Height(height)), pq, "gap {gap}");
            assert!(is_pq_falcon_active(&network, Height(height)));
        }
        assert_eq!(script_flags(&network, Height(vault_height)), vault);
        assert_eq!(script_flags(&network, Height(SPEND_HEIGHT)), vault);
    }

    // PQREADY alone: the post-quantum flags at every height from it, never Vault's.
    let alone = split_testnet(None);
    assert_eq!(script_flags(&alone, Height(PQREADY_HEIGHT - 1)), base);
    for height in [PQREADY_HEIGHT, SPEND_HEIGHT, Height::MAX.0] {
        assert_eq!(script_flags(&alone, Height(height)), pq);
    }

    // The same height: one step from nothing to the union.
    let same = split_testnet(Some(0));
    assert_eq!(script_flags(&same, Height(PQREADY_HEIGHT - 1)), base);
    assert_eq!(script_flags(&same, Height(PQREADY_HEIGHT)), vault);
    // A network that names only Vault is the same schedule.
    let vault_only = vault_testnet();
    assert_eq!(VAULT_HEIGHT, PQREADY_HEIGHT);
    for height in [0, PQREADY_HEIGHT - 1, PQREADY_HEIGHT, SPEND_HEIGHT] {
        assert_eq!(
            script_flags(&vault_only, Height(height)),
            script_flags(&same, Height(height))
        );
    }

    // A regtest has no Falcon height unless configured: PQREADY admits SLH-DSA only.
    let regtest = Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
        overwinter: Some(1),
        sapling: Some(1),
        blossom: Some(1),
        heartwood: Some(1),
        canopy: Some(1),
        pqready: Some(PQREADY_HEIGHT),
        vault: Some(PQREADY_HEIGHT + 10),
        ..Default::default()
    }));
    assert_eq!(
        script_flags(&regtest, Height(PQREADY_HEIGHT)),
        base | Flags::Pq
    );
    assert_eq!(
        script_flags(&regtest, Height(PQREADY_HEIGHT + 10)),
        base | Flags::Pq | Flags::CHECKSEQUENCEVERIFY | Flags::Vault
    );
}

/// `OP_CHECKPQSIG` before and after PQREADY: the `pq_vectors` spends are bad opcodes below the
/// PQREADY height and verify from it, before Vault and after.
#[test]
fn pq_spends_verify_from_pqready() {
    let pq = load_pinned("pq_vectors.json");
    let vault = load_pinned("vault_vectors.json");
    let transaction: Transaction = hex_field(&vault["ownerSpends"][0], "tx")
        .zcash_deserialize_into()
        .expect("the vector transaction parses");
    let keys = pq["keys"].as_array().expect("keys");
    let spends = pq["spends"].as_array().expect("spends");
    let mut verified = 0;

    for gap in [1, 10] {
        let network = split_testnet(Some(gap));
        let vault_height = PQREADY_HEIGHT + gap;
        for spend in spends {
            let scheme = int_field(spend, "scheme");
            let key = &keys[usize::try_from(int_field(spend, "key")).expect("a key index")];
            let msg: [u8; 32] = hex_field(key, "msg").try_into().expect("a 32-byte message");
            let raw = script::Raw::from_raw_parts(
                hex_field(spend, "scriptSig"),
                hex_field(spend, "scriptPubKey"),
            );
            let eval = |height: u32| {
                let sighash =
                    move |_: &script::Code, _: &zcash_script::signature::HashType| Some(msg);
                let base = CallbackTransactionSignatureChecker {
                    sighash: &sighash,
                    lock_time: 0,
                    is_final: true,
                };
                let ctx = context(&network, height, None);
                let checker = YcashSignatureChecker::new(base, &transaction, 0, &ctx)
                    .expect("input 0 spends a prevout");
                raw.eval(ctx.flags(), &checker)
            };

            let before = eval(PQREADY_HEIGHT - 1);
            assert!(
                matches!(
                    before,
                    Err((
                        _,
                        script::Error::Interpreter(_, interpreter::Error::BadOpcode)
                    ))
                ),
                "scheme {scheme}: a bad opcode before PQREADY: {before:?}"
            );
            for height in (PQREADY_HEIGHT..vault_height).chain([vault_height, SPEND_HEIGHT]) {
                assert_eq!(eval(height), Ok(true), "scheme {scheme} at {height}");
                verified += 1;
            }
        }
    }
    assert!(verified > 0);
}

/// Loads `testdata/pqready/pqready_spend_vectors.json`: TX_PQPKH spends signed outside this tree
/// (kogany only verifies) by ycash6's test framework, for the Ycash Canopy, the PQREADY and the
/// Vault branch ID, with the framework's ZIP-243 digest of each
/// (`testdata/pqready/gen_pqready_spend_vectors.py`).
fn load_pqready_spends() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/pqready/pqready_spend_vectors.json");
    let bytes = std::fs::read(path).expect("the PQREADY spend vectors are present");
    let vectors: Value = serde_json::from_slice(&bytes).expect("the vector file is JSON");
    assert_eq!(vectors["format"], "kogany-pqready-spend-vectors-1");
    vectors
}

/// A signed post-quantum spend in a PQREADY-only epoch: the v4 signature hash under branch ID
/// `0x50515231` is the one ycash6's test framework computed, and a TX_PQPKH spend signed over it
/// (SLH-DSA and Falcon) verifies through the script verifier at every height of the PQREADY
/// epoch and at no other. The same spend signed for Canopy or for Vault fails there; the one
/// signed for Vault verifies from the Vault height.
#[test]
fn pqready_epoch_spends_verify_under_the_pqready_branch_id() {
    use zakura_chain::transaction::HashType;

    let vectors = load_pqready_spends();
    let pinned = load_pinned("pq_vectors.json");
    let spends = vectors["spends"].as_array().expect("spends");
    let (mut digests, mut verified, mut refused, mut schemes) = (0, 0, 0, Vec::new());

    for gap in [1, 10] {
        let network = split_testnet(Some(gap));
        let vault_height = PQREADY_HEIGHT + gap;
        // Each epoch: its name in the vectors, its upgrade and the heights checked.
        let epochs = [
            ("canopy", NetworkUpgrade::Canopy, vec![PQREADY_HEIGHT - 1]),
            (
                "pqready",
                NetworkUpgrade::PqReady,
                (PQREADY_HEIGHT..vault_height).collect(),
            ),
            (
                "vault",
                NetworkUpgrade::Vault,
                vec![vault_height, vault_height + 1, SPEND_HEIGHT],
            ),
        ];
        for (name, nu, heights) in &epochs {
            let id = nu.branch_id_on(&network).expect("a branch id");
            assert_eq!(
                vectors["branchIds"][*name],
                format!("{:08x}", u32::from(id)),
                "{name}"
            );
            for &height in heights {
                assert_eq!(NetworkUpgrade::current(&network, Height(height)), *nu);
            }
        }
        assert_eq!(vectors["branchIds"]["pqready"], "50515231");

        for spend in spends {
            let scheme = int_field(spend, "scheme");
            let signed_for = spend["branch"].as_str().expect("a branch name");
            let label = format!("scheme {scheme} signed for {signed_for}, gap {gap}");
            // The key is the pinned vector's, and the spent output is its TX_PQPKH.
            let key = &pinned["keys"][usize::try_from(int_field(spend, "key")).expect("an index")];
            let lock = hex_field(spend, "scriptPubKey");
            let mut pqpkh = vec![0x20];
            pqpkh.extend_from_slice(&hex_field(key, "keyhash"));
            pqpkh.extend_from_slice(&[0x50 + u8::try_from(scheme).expect("a scheme"), 0xc2]);
            assert_eq!(lock, pqpkh, "{label}");

            let transaction: Arc<Transaction> = hex_field(spend, "tx")
                .zcash_deserialize_into()
                .expect("the vector transaction parses");
            let input = n_in(spend);
            let outputs = Arc::new(vec![transparent::Output {
                value: Amount::try_from(int_field(spend, "amount")).expect("a valid amount"),
                lock_script: transparent::Script::new(&lock),
            }]);

            for (name, nu, heights) in &epochs {
                // The digest kogany computes for this epoch against the framework's.
                let digest = transaction
                    .sighasher_on(&network, *nu, outputs.clone())
                    .expect("a v4 transaction has a signature hash in every epoch")
                    .sighash(HashType::ALL, Some((input, lock.clone())));
                assert_eq!(
                    hex::encode(digest.0) == spend["sighash"].as_str().expect("a sighash"),
                    *name == signed_for,
                    "{label}: the {name} digest"
                );
                digests += 1;

                let cached = CachedFfiTransaction::new_on(
                    &network,
                    transaction.clone(),
                    outputs.clone(),
                    *nu,
                )
                .expect("a v4 transaction is valid in every epoch");
                for &height in heights {
                    let result = cached.is_valid_in(input, &context(&network, height, None));
                    if *name == "canopy" {
                        // No OP_CHECKPQSIG before PQREADY, whatever the signature commits to.
                        assert_eq!(
                            interpreter_error(result),
                            Some(interpreter::Error::BadOpcode),
                            "{label} at {height}"
                        );
                    } else if *name == signed_for {
                        assert_eq!(result, Ok(()), "{label} at {height}");
                        if *name == "pqready" {
                            verified += 1;
                            schemes.push(scheme);
                        }
                    } else {
                        let error = result.expect_err("a signature for another epoch fails");
                        assert!(error.is_script_failure(), "{label} at {height}: {error:?}");
                        refused += 1;
                    }
                }
            }
        }
    }
    schemes.sort_unstable();
    schemes.dedup();
    assert_eq!(
        schemes,
        [1, 2],
        "both schemes verified in the PQREADY epoch"
    );
    // Six spends, three epochs, two schedules; the PQREADY epoch is 1 and 10 blocks long.
    assert_eq!((digests, verified, refused), (36, 22, 68));
}

/// The vault opcodes between PQREADY and Vault: `OP_CHECKSETSIG` is a bad opcode there, as
/// before any upgrade, and 0xb2 is still `OP_NOP3`. Both take their Vault meaning at the Vault
/// height.
#[test]
fn vault_opcodes_are_refused_between_pqready_and_vault() {
    let vectors = load_pinned("vault_vectors.json");
    let sets = VectorSets::new(&vectors);
    let spends = vectors["spends"].as_array().expect("spends");

    for gap in [1, 10] {
        let network = split_testnet(Some(gap));
        let vault_height = PQREADY_HEIGHT + gap;
        for spend in spends {
            let name = name_of(spend);
            let tx = prepared(spend, &network, 0);
            let input = n_in(spend);
            for height in (PQREADY_HEIGHT - 1)..vault_height {
                assert_eq!(
                    interpreter_error(
                        tx.is_valid_in(input, &context(&network, height, Some(sets.state())))
                    ),
                    Some(interpreter::Error::BadOpcode),
                    "{name} at {height}, gap {gap}"
                );
            }
        }
        // 0xb2 is OP_NOP3 until Vault: any sequence passes.
        let at = |height| context(&network, height, None);
        for height in (PQREADY_HEIGHT - 1)..vault_height {
            for sequence in [0, 143, u32::MAX] {
                assert_eq!(csv_spend(sequence).is_valid_in(0, &at(height)), Ok(()));
            }
        }
        assert_eq!(
            interpreter_error(csv_spend(0).is_valid_in(0, &at(vault_height))),
            Some(interpreter::Error::UnsatisfiedLockTime)
        );
        assert_eq!(csv_spend(144).is_valid_in(0, &at(vault_height)), Ok(()));
    }

    // PQREADY alone: the set opcodes stay bad opcodes at every height.
    let alone = split_testnet(None);
    let spend = &spends[0];
    let transaction: Arc<Transaction> = hex_field(spend, "tx")
        .zcash_deserialize_into()
        .expect("the vector transaction parses");
    let lock_script = transparent::Script::new(&hex_field(spend, "scriptCode"));
    let outputs = (0..transaction.inputs().len())
        .map(|_| transparent::Output {
            value: Amount::try_from(int_field(spend, "amount")).expect("a valid amount"),
            lock_script: lock_script.clone(),
        })
        .collect();
    let tx = CachedFfiTransaction::new(transaction, Arc::new(outputs), NetworkUpgrade::PqReady)
        .expect("a v4 transaction is valid under PQREADY");
    assert_eq!(
        interpreter_error(tx.is_valid_in(
            n_in(spend),
            &context(&alone, SPEND_HEIGHT, Some(sets.state()))
        )),
        Some(interpreter::Error::BadOpcode)
    );
}

// ---- OP_CHECKSEQUENCEVERIFY from nSequence --------------------------------------------------

/// A v4 transaction whose input 0 has `sequence` and an empty scriptSig, spending
/// `<144> OP_CHECKSEQUENCEVERIFY OP_DROP OP_1`.
fn csv_spend(sequence: u32) -> CachedFfiTransaction {
    let vectors = load_pinned("vault_vectors.json");
    let mut transaction: Transaction = hex_field(&vectors["ownerSpends"][0], "tx")
        .zcash_deserialize_into()
        .expect("the vector transaction parses");
    let Transaction::V4 { inputs, .. } = &mut transaction else {
        panic!("a v4 vector transaction");
    };
    let Some(transparent::Input::PrevOut {
        unlock_script,
        sequence: input_sequence,
        ..
    }) = inputs.first_mut()
    else {
        panic!("input 0 spends a prevout");
    };
    *unlock_script = transparent::Script::new(&[]);
    *input_sequence = sequence;
    // 144 = 0x90 0x00 as a minimal script number; 0xb2 0x75 0x51.
    let lock_script = transparent::Script::new(&[0x02, 0x90, 0x00, 0xb2, 0x75, 0x51]);
    let outputs = transaction
        .inputs()
        .iter()
        .map(|_| transparent::Output {
            value: Amount::try_from(1_000).expect("a valid amount"),
            lock_script: lock_script.clone(),
        })
        .collect();
    CachedFfiTransaction::new(
        Arc::new(transaction),
        Arc::new(outputs),
        NetworkUpgrade::Vault,
    )
    .expect("a v4 transaction is valid under Vault")
}

#[test]
fn check_sequence_reads_the_input_sequence() {
    let regtest = vault_regtest();
    let at = |height| context(&regtest, height, None);

    assert_eq!(csv_spend(144).is_valid_in(0, &at(SPEND_HEIGHT)), Ok(()));
    assert_eq!(csv_spend(145).is_valid_in(0, &at(SPEND_HEIGHT)), Ok(()));
    // The upper bits of nSequence beyond the mask do not count.
    assert_eq!(
        csv_spend(144 | 0x0001_0000).is_valid_in(0, &at(SPEND_HEIGHT)),
        Ok(())
    );
    for (sequence, why) in [
        (143, "a shorter relative lock"),
        (0, "no relative lock"),
        (
            144 | interpreter::SEQUENCE_LOCKTIME_DISABLE_FLAG,
            "the input's lock disabled",
        ),
        (
            144 | interpreter::SEQUENCE_LOCKTIME_TYPE_FLAG,
            "a time-based input lock",
        ),
        (u32::MAX, "a final input"),
    ] {
        assert_eq!(
            interpreter_error(csv_spend(sequence).is_valid_in(0, &at(SPEND_HEIGHT))),
            Some(interpreter::Error::UnsatisfiedLockTime),
            "{why}"
        );
    }
    // Before Vault 0xb2 is OP_NOP3: the same v4 transaction passes whatever its sequence.
    for sequence in [0, 143, u32::MAX] {
        assert_eq!(
            csv_spend(sequence).is_valid_in(0, &at(VAULT_HEIGHT - 1)),
            Ok(())
        );
        assert_eq!(csv_spend(sequence).is_valid(0), Ok(()));
    }
}

/// kogany (Yugen M5, package Y8): ycash6 `DepositSignatureChecker`. A P2PKH deposit input
/// signing the deposit sighash under `SIGHASH_ALL` verifies; another hash type, a signature
/// over another message, a non-push scriptSig (SIGPUSHONLY) and an extra stack item
/// (CLEANSTACK) fail.
#[test]
fn deposit_inputs_sign_the_deposit_sighash_under_sighash_all_only() {
    use ripemd::{Digest as _, Ripemd160};
    use secp256k1::{Message, SecretKey};
    use sha2::Sha256;

    let secret_key = SecretKey::from_secret_bytes([0x5d; 32]).expect("valid secret key");
    let pubkey = secp256k1::PublicKey::from_secret_key(&secret_key).serialize();
    let hash: [u8; 20] = Ripemd160::digest(Sha256::digest(pubkey)).into();
    let mut lock = vec![0x76, 0xa9, 0x14];
    lock.extend_from_slice(&hash);
    lock.extend_from_slice(&[0x88, 0xac]);
    // The checker hands the scriptCode to the caller's sighash: here a digest of it.
    let sighash =
        |code: &[u8]| -> [u8; 32] { Sha256::digest([b"dep".as_slice(), code].concat()).into() };
    let script_sig = |hash_type: u8, message: [u8; 32]| {
        let der = secp256k1::ecdsa::sign(Message::from_digest(message), &secret_key)
            .serialize_der()
            .to_vec();
        let mut s = vec![u8::try_from(der.len() + 1).unwrap()];
        s.extend_from_slice(&der);
        s.push(hash_type);
        s.push(33);
        s.extend_from_slice(&pubkey);
        s
    };
    let network = zakura_chain::parameters::Network::Mainnet;
    let flags = crate::deposit_script_flags(&network, Height(1));
    let message = sighash(&lock);
    assert!(
        crate::verify_deposit_input(&script_sig(0x01, message), &lock, flags, &sighash).is_ok()
    );
    assert!(
        crate::verify_deposit_input(&script_sig(0x81, message), &lock, flags, &sighash).is_err()
    );
    assert!(
        crate::verify_deposit_input(&script_sig(0x01, [7; 32]), &lock, flags, &sighash).is_err()
    );
    let mut extra = vec![0x51];
    extra.extend_from_slice(&script_sig(0x01, message));
    assert!(crate::verify_deposit_input(&extra, &lock, flags, &sighash).is_err());
    let mut not_push = script_sig(0x01, message);
    not_push.push(0x76); // OP_DUP
    assert!(crate::verify_deposit_input(&not_push, &lock, flags, &sighash).is_err());
}

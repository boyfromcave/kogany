// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! Shared post-quantum signatures, the consensus rule: the cases of
//! `testdata/yellowback/pq_shared_vectors.json` with ycash6's error texts, the roles against a
//! pair-by-pair model, the precheck, and what no vector can hold (ycash6
//! `src/test/pq_shared_tests.cpp`).
//!
//! Shared signatures are built here through [`PQ_FEATURE_BUILT`], whatever
//! [`PqFeature::is_built`] says.

use std::{path::PathBuf, sync::Arc, time::Instant};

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
    transaction::{self, LockTime, Transaction, YugenField},
    transparent,
};
use zcash_script::{interpreter::Flags, script};

use super::{
    is_pq_coin, pq_share_roles, precheck, tests::PQ_FEATURE_BUILT, PqPrecheck, PqShareRole,
};
use crate::{
    deposit_script_flags, script_error_string, verify_deposit_input, CachedFfiTransaction, Error,
    ScriptContext,
};

use PqShareRole::{Leader, Member, None as NoRole};

const HEIGHT: u32 = 10;

const SHARED: &str = "OP_CHECKPQSIG shared signature group not valid";
const EVAL_FALSE: &str =
    "Script evaluated without error but finished with a false/empty top stack element";
const STACK: &str = "Operation not valid with the current stack size";
const SCHEME: &str = "OP_CHECKPQSIG scheme unknown or not active";
const HASH_TYPE: &str = "Signature hash type missing or not understood";
const BAD_OPCODE: &str = "Opcode missing or not understood";
const PUSH_ONLY: &str = "Only non-push operators allowed in signatures";

// ---- the switch ---------------------------------------------------------------------------

/// Restores what the rule asks on this thread.
struct Built(fn(PqFeature) -> bool);

impl Drop for Built {
    fn drop(&mut self) {
        PQ_FEATURE_BUILT.set(self.0);
    }
}

/// Shared signatures built, or not, on this thread until the guard drops.
#[must_use]
fn built(answer: bool) -> Built {
    Built(PQ_FEATURE_BUILT.replace(if answer { |_| true } else { |_| false }))
}

// ---- the vectors --------------------------------------------------------------------------

/// The vector file, after checking it against `testdata/yellowback/PIN`.
fn vectors() -> Value {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/yellowback");
    let name = "pq_shared_vectors.json";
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
    assert_eq!(vectors["format"], "ycash-pq-shared-vectors-1");
    vectors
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

/// One case of the file.
struct Case<'a> {
    name: &'a str,
    transaction: Transaction,
    spent: Vec<transparent::Output>,
    upgrade: NetworkUpgrade,
    flags: Vec<&'a str>,
    roles: Vec<PqShareRole>,
    inputs: Vec<&'a str>,
    valid: bool,
}

impl<'a> Case<'a> {
    fn new(case: &'a Value) -> Self {
        let upgrade = match case["branchId"].as_str().expect("a branch id") {
            "50515231" => NetworkUpgrade::PqReady,
            "6d5b7a31" => NetworkUpgrade::Vault,
            "59474e30" => NetworkUpgrade::Yugen,
            other => panic!("branch id {other}"),
        };
        Self {
            name: case["name"].as_str().expect("a name"),
            transaction: hex_field(case, "tx")
                .zcash_deserialize_into()
                .expect("the transaction parses"),
            spent: case["spent"]
                .as_array()
                .expect("spent")
                .iter()
                .map(|coin| transparent::Output {
                    value: Amount::try_from(coin["value"].as_u64().expect("zatoshi"))
                        .expect("valid"),
                    lock_script: transparent::Script::new(&hex_field(coin, "script")),
                })
                .collect(),
            upgrade,
            flags: strings(case, "flags"),
            roles: strings(case, "roles")
                .into_iter()
                .map(|role| match role {
                    "NONE" => NoRole,
                    "LEADER" => Leader,
                    "MEMBER" => Member,
                    other => panic!("role {other}"),
                })
                .collect(),
            inputs: strings(case, "inputs"),
            valid: case["valid"].as_bool().expect("valid"),
        }
    }

    fn has(&self, flag: &str) -> bool {
        self.flags.contains(&flag)
    }

    /// The context whose flags are the case's, on a network where they are consensus.
    fn context(&self) -> ScriptContext {
        let (network, height) = match (self.has("PQ"), self.has("PQ_FALCON"), self.has("VAULT")) {
            (false, false, false) => (testnet(false), HEIGHT - 1),
            (true, false, false) => (regtest_without_falcon(), HEIGHT),
            (true, true, vault) => (testnet(vault), HEIGHT),
            other => panic!("{}: flags {other:?}", self.name),
        };
        let mut context = ScriptContext::new(network, Height(height), None);
        if self.has("STRICTENC") {
            context.policy_flags = Flags::StrictEnc;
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
                    "STRICTENC" => Flags::StrictEnc,
                    other => panic!("flag {other}"),
                }
        });
        assert_eq!(context.flags(), named, "{}", self.name);
        context
    }

    fn cached(&self) -> CachedFfiTransaction {
        cached(&self.transaction, &self.spent, self.upgrade)
    }

    /// The input has an empty scriptSig and spends a post-quantum coin.
    fn is_empty_pq(&self, index: usize) -> bool {
        script_sig(&self.transaction, index).is_empty()
            && is_pq_coin(self.spent[index].lock_script.as_raw_bytes())
    }
}

/// The cache of `transaction` under `upgrade`'s branch id. The branch ids are the same on every
/// test network.
fn cached(
    transaction: &Transaction,
    spent: &[transparent::Output],
    upgrade: NetworkUpgrade,
) -> CachedFfiTransaction {
    CachedFfiTransaction::new_on(
        &testnet(true),
        Arc::new(transaction.clone()),
        Arc::new(spent.to_vec()),
        upgrade,
    )
    .expect("a v4 transaction")
}

/// ycashd's `ScriptErrorString` of every input, empty for success.
fn verdicts(cached: &CachedFfiTransaction, context: &ScriptContext) -> Vec<&'static str> {
    (0..cached.inputs().len())
        .map(|index| {
            cached
                .is_valid_in(index, context)
                .map_or_else(|error| script_error_string(&error), |()| "")
        })
        .collect()
}

fn roles_of(cached: &CachedFfiTransaction) -> Vec<PqShareRole> {
    cached
        .pq_share_roles
        .clone()
        .unwrap_or_else(|| vec![NoRole; cached.inputs().len()])
}

// ---- networks -----------------------------------------------------------------------------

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

/// A regtest with PQREADY at `HEIGHT`: no Falcon (ycash6's regtest default).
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

/// PQREADY with Falcon, no Vault: the flags of most cases.
fn pq_context() -> ScriptContext {
    ScriptContext::new(testnet(false), Height(HEIGHT), None)
}

// ---- transactions -------------------------------------------------------------------------

fn inputs_of(transaction: &mut Transaction) -> &mut Vec<transparent::Input> {
    match transaction {
        Transaction::V1 { inputs, .. }
        | Transaction::V2 { inputs, .. }
        | Transaction::V3 { inputs, .. }
        | Transaction::V4 { inputs, .. }
        | Transaction::V5 { inputs, .. }
        | Transaction::V6 { inputs, .. } => inputs,
    }
}

fn script_sig(transaction: &Transaction, index: usize) -> &[u8] {
    match &transaction.inputs()[index] {
        transparent::Input::PrevOut { unlock_script, .. } => unlock_script.as_raw_bytes(),
        transparent::Input::Coinbase { .. } => panic!("no coinbase input"),
    }
}

fn set_script_sig(transaction: &mut Transaction, index: usize, script_sig: &[u8]) {
    match &mut inputs_of(transaction)[index] {
        transparent::Input::PrevOut { unlock_script, .. } => {
            *unlock_script = transparent::Script::new(script_sig);
        }
        transparent::Input::Coinbase { .. } => panic!("no coinbase input"),
    }
}

fn input(index: usize, script_sig: &[u8]) -> transparent::Input {
    transparent::Input::PrevOut {
        outpoint: transparent::OutPoint {
            hash: transaction::Hash([0x77; 32]),
            index: u32::try_from(index).expect("few inputs"),
        },
        unlock_script: transparent::Script::new(script_sig),
        sequence: u32::MAX,
    }
}

fn coin(index: usize, script: &[u8]) -> transparent::Output {
    transparent::Output {
        value: Amount::try_from(1000 + u64::try_from(index).expect("few inputs")).expect("valid"),
        lock_script: transparent::Script::new(script),
    }
}

/// A v4 transaction that spends `coins`, one input each, with these scriptSigs.
fn spend(coins: &[&[u8]], script_sigs: &[&[u8]]) -> (Transaction, Vec<transparent::Output>) {
    assert_eq!(coins.len(), script_sigs.len());
    let transaction = Transaction::V4 {
        inputs: script_sigs
            .iter()
            .enumerate()
            .map(|(index, script_sig)| input(index, script_sig))
            .collect(),
        outputs: vec![coin(0, &[0x51])],
        lock_time: LockTime::unlocked(),
        expiry_height: Height(0),
        joinsplit_data: None,
        sapling_shielded_data: None,
        yugen: None,
    };
    let spent = coins
        .iter()
        .enumerate()
        .map(|(index, script)| coin(index, script))
        .collect();
    (transaction, spent)
}

/// `0x20 <keyHash> OP_n OP_CHECKPQSIG` with a key hash of `fill`.
fn pq_script(fill: u8, scheme: u8) -> Vec<u8> {
    let mut script = vec![0x20];
    script.extend_from_slice(&[fill; 32]);
    script.extend_from_slice(&[0x50 + scheme, 0xc2]);
    script
}

/// The roles of a transaction whose input `i` spends `coins[i]`, with an empty scriptSig where
/// `empty[i]`.
fn roles(coins: &[&[u8]], empty: &[bool]) -> Vec<PqShareRole> {
    let script_sigs: Vec<&[u8]> = empty
        .iter()
        .map(|empty| if *empty { &[][..] } else { &[0x51][..] })
        .collect();
    let (transaction, spent) = spend(coins, &script_sigs);
    pq_share_roles(&transaction, &spent).unwrap_or_else(|| vec![NoRole; coins.len()])
}

/// A deterministic generator (xorshift64).
struct Random(u64);

impl Random {
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % u64::try_from(bound).expect("a small bound")).expect("small")
    }
}

/// The coins of the random transactions: two Falcon addresses, an SLH-DSA one, a Bonsai one,
/// then scripts that are no post-quantum coin (scheme 4, the scheme as a data push, P2SH,
/// anyone can spend).
fn random_coins() -> [(Vec<u8>, bool); 8] {
    let mut data_push = pq_script(0xa0, 2);
    data_push.splice(33..34, [0x01, 0x02]);
    let mut p2sh = vec![0xa9, 0x14];
    p2sh.extend_from_slice(&[0x33; 20]);
    p2sh.push(0x87);
    [
        (pq_script(0xa0, 2), true),
        (pq_script(0xb0, 2), true),
        (pq_script(0xa0, 1), true),
        (pq_script(0xa0, 3), true),
        (pq_script(0xa0, 4), false),
        (data_push, false),
        (p2sh, false),
        (vec![0x51], false),
    ]
}

/// The scriptSigs of the random transactions: empty, `OP_0`, `OP_1`, `OP_NOP` (no push),
/// `OP_RESERVED` (counts as a push).
const RANDOM_SCRIPT_SIGS: [&[u8]; 5] = [&[], &[0x00], &[0x51], &[0x61], &[0x50]];

/// A random transaction of up to 12 inputs. More than half of the scriptSigs are empty when
/// `many_empty`.
fn random_spend(
    random: &mut Random,
    many_empty: bool,
) -> (Transaction, Vec<transparent::Output>, Vec<bool>) {
    let coins = random_coins();
    let kinds = if random.below(3) == 0 { 8 } else { 3 };
    let count = 1 + random.below(12);
    let picked: Vec<usize> = (0..count).map(|_| random.below(kinds)).collect();
    let script_sigs: Vec<&[u8]> = (0..count)
        .map(|_| {
            if many_empty && random.below(3) != 0 {
                &[][..]
            } else {
                RANDOM_SCRIPT_SIGS[random.below(RANDOM_SCRIPT_SIGS.len())]
            }
        })
        .collect();
    let scripts: Vec<&[u8]> = picked.iter().map(|kind| &coins[*kind].0[..]).collect();
    let (transaction, spent) = spend(&scripts, &script_sigs);
    let is_pq = picked.iter().map(|kind| coins[*kind].1).collect();
    (transaction, spent, is_pq)
}

/// The roles from the contract, pair by pair: no map, no first pass.
fn model_roles(
    transaction: &Transaction,
    spent: &[transparent::Output],
    is_pq: &[bool],
) -> Option<Vec<PqShareRole>> {
    let count = spent.len();
    let mut roles = vec![NoRole; count];
    for index in 0..count {
        if !is_pq[index] {
            continue;
        }
        let same: Vec<usize> = (0..count)
            .filter(|other| spent[*other].lock_script == spent[index].lock_script)
            .collect();
        let others_empty = same[1..]
            .iter()
            .all(|other| script_sig(transaction, *other).is_empty());
        if same.len() < 2 || !others_empty || script_sig(transaction, same[0]).is_empty() {
            continue;
        }
        roles[index] = if index == same[0] { Leader } else { Member };
    }
    roles.contains(&Leader).then_some(roles)
}

// ---- tests --------------------------------------------------------------------------------

/// Every case of the file: the roles, ycash6's error text of each input and the verdict of the
/// transaction. Without a context, and on a node that does not build shared signatures, a
/// shared spend is refused and every other input has the same verdict.
#[test]
fn case_vectors() {
    let vectors = vectors();
    let cases = vectors["cases"].as_array().expect("cases");
    assert_eq!(cases.len(), 207);
    let (mut leaders, mut members) = (0, 0);
    for case in cases {
        let case = Case::new(case);
        let name = case.name;
        let context = case.context();
        let count = case.spent.len();
        assert_eq!(case.inputs.len(), count, "{name}");
        assert_eq!(case.roles.len(), count, "{name}");

        let shared = {
            let _built = built(true);
            let cached = case.cached();
            assert_eq!(roles_of(&cached), case.roles, "{name}");
            let verdicts = verdicts(&cached, &context);
            assert_eq!(verdicts, case.inputs, "{name}");
            assert_eq!(
                verdicts.iter().all(|text| text.is_empty()),
                case.valid,
                "{name}"
            );

            // `is_valid` has no context: no post-quantum opcode, so no shared spend.
            for index in 0..count {
                if case.roles[index] != NoRole || case.is_empty_pq(index) {
                    assert_eq!(
                        cached.is_valid(index).as_ref().map_err(script_error_string),
                        Err(BAD_OPCODE),
                        "{name}: input {index}"
                    );
                }
            }
            verdicts
        };

        // Not built: no role, and the verdicts of the node before the rule.
        let _built = built(false);
        let cached = case.cached();
        assert_eq!(cached.pq_share_roles, None, "{name}");
        let before = verdicts(&cached, &context);
        for index in 0..count {
            let what = format!("{name}: input {index}");
            if !case.has("PQ") {
                assert_eq!(before[index], shared[index], "{what}");
            } else if case.is_empty_pq(index) {
                // The opcode finds no key and no signature, or first a scheme that is not active.
                let inactive = match case.spent[index].lock_script.as_raw_bytes()[33] {
                    0x52 => !case.has("PQ_FALCON"),
                    0x53 => true,
                    _ => false,
                };
                let expected = if inactive { SCHEME } else { STACK };
                assert_eq!(before[index], expected, "{what}");
            } else if case.roles[index] == NoRole {
                assert_eq!(before[index], shared[index], "{what}");
            } else if case.valid {
                // A leader: the byte 0x11 is no hash type, and the message is another.
                let expected = if case.has("STRICTENC") {
                    HASH_TYPE
                } else {
                    EVAL_FALSE
                };
                assert_eq!(before[index], expected, "{what}");
            }
        }
        leaders += case.roles.iter().filter(|role| **role == Leader).count();
        members += case.roles.iter().filter(|role| **role == Member).count();
    }
    assert!(
        leaders > 100 && members > 100,
        "{leaders} leaders, {members} members"
    );
}

/// No post-quantum coin with an empty scriptSig: the same verdict and error with and without
/// shared signatures. The transactions are the cases of the file, with every such scriptSig
/// filled: by `OP_0`, and by the first scriptSig of the transaction that is not empty.
#[test]
fn without_an_empty_pq_input_nothing_changes() {
    let vectors = vectors();
    let (mut transactions, mut accepted) = (0, 0);
    for case in vectors["cases"].as_array().expect("cases") {
        let case = Case::new(case);
        let context = case.context();
        let count = case.spent.len();
        let first_full = (0..count)
            .map(|index| script_sig(&case.transaction, index).to_vec())
            .find(|script_sig| !script_sig.is_empty());
        let mut fillers = vec![vec![0x00]];
        fillers.extend(first_full);
        for filler in fillers {
            let mut transaction = case.transaction.clone();
            for index in 0..count {
                if case.is_empty_pq(index) {
                    set_script_sig(&mut transaction, index, &filler);
                }
            }
            let run = |answer: bool| {
                let _built = built(answer);
                let cached = cached(&transaction, &case.spent, case.upgrade);
                assert_eq!(cached.pq_share_roles, None, "{}", case.name);
                verdicts(&cached, &context)
            };
            let with = run(true);
            assert_eq!(with, run(false), "{}", case.name);
            transactions += 1;
            accepted += with.iter().filter(|text| text.is_empty()).count();
        }
    }
    assert!(
        transactions > 400 && accepted > 100,
        "{transactions}, {accepted}"
    );
}

/// Random transactions: the roles are the model's, a member is valid, an empty scriptSig on a
/// post-quantum coin without a role is refused, a leader that is not push-only is refused, and
/// every other input has the verdict of a node without shared signatures.
#[test]
fn random_transactions() {
    let context = pq_context();
    let strict = {
        let mut context = pq_context();
        context.policy_flags = Flags::StrictEnc;
        context
    };
    let mut random = Random(0x5551_5551_5551_5551);
    let (mut groups, mut without_empty) = (0, 0);
    for round in 0..8000 {
        let (transaction, spent, is_pq) = random_spend(&mut random, round % 2 == 0);
        let context = if round % 5 == 0 { &strict } else { &context };
        let what = format!("round {round}: {transaction:?}");

        let (roles, with) = {
            let _built = built(true);
            let cached = cached(&transaction, &spent, NetworkUpgrade::PqReady);
            assert_eq!(
                cached.pq_share_roles,
                model_roles(&transaction, &spent, &is_pq),
                "{what}"
            );
            (roles_of(&cached), verdicts(&cached, context))
        };
        let before = {
            let _built = built(false);
            verdicts(
                &cached(&transaction, &spent, NetworkUpgrade::PqReady),
                context,
            )
        };
        groups += usize::from(roles.contains(&Leader));

        let mut any_empty_pq = false;
        for index in 0..spent.len() {
            let script_sig = script_sig(&transaction, index);
            let empty_pq = is_pq[index] && script_sig.is_empty();
            any_empty_pq |= empty_pq;
            let expected = match roles[index] {
                Member => "",
                NoRole if empty_pq => SHARED,
                Leader if script_sig == [0x61] => PUSH_ONLY,
                _ => before[index],
            };
            assert_eq!(with[index], expected, "input {index} of {what}");
        }
        if !any_empty_pq {
            assert_eq!(roles, vec![NoRole; spent.len()], "{what}");
            assert_eq!(with, before, "{what}");
            without_empty += 1;
        }
    }
    assert!(
        groups > 1000 && without_empty > 1000,
        "{groups}, {without_empty}"
    );
}

/// The role table of ycash6's `roles` test, the exact shape of a coin that can share, and the
/// transactions that have no group at all.
#[test]
fn role_table() {
    let _built = built(true);
    let (a, b, other) = (pq_script(1, 2), pq_script(2, 2), vec![0x51]);
    let (a, b, other) = (&a[..], &b[..], &other[..]);

    assert_eq!(roles(&[a, a], &[false, true]), [Leader, Member]);
    assert_eq!(
        roles(
            &[other, a, b, a, b, a],
            &[true, false, false, true, true, true]
        ),
        [NoRole, Leader, Leader, Member, Member, Member]
    );
    assert_eq!(
        roles(&[a, b, b], &[false, false, true]),
        [NoRole, Leader, Member]
    );
    // Malformed: no role, and another group is not disturbed.
    assert_eq!(roles(&[a, a], &[true, false]), [NoRole; 2]);
    assert_eq!(roles(&[a, a], &[true, true]), [NoRole; 2]);
    assert_eq!(roles(&[a], &[true]), [NoRole]);
    assert_eq!(roles(&[a, a, a], &[false, true, false]), [NoRole; 3]);
    assert_eq!(roles(&[a, a, a], &[true, true, false]), [NoRole; 3]);
    assert_eq!(
        roles(&[b, a, b, a], &[true, false, true, true]),
        [NoRole, Leader, NoRole, Member]
    );
    // Not one empty scriptSig.
    assert_eq!(roles(&[a, a], &[false, false]), [NoRole; 2]);

    // Only `0x20 <keyHash> OP_1..OP_3 OP_CHECKPQSIG` has a role: every other value of each of
    // its three fixed bytes, and every other length, has none.
    let two = |script: &[u8]| roles(&[script, script], &[false, true])[1] == Member;
    let good = pq_script(0x42, 2);
    for byte in 0..=u8::MAX {
        for (at, allowed) in [
            (0, &[0x20][..]),
            (33, &[0x51, 0x52, 0x53][..]),
            (34, &[0xc2][..]),
        ] {
            let mut script = good.clone();
            script[at] = byte;
            assert_eq!(
                two(&script),
                allowed.contains(&byte),
                "byte {at} = {byte:#04x}"
            );
            assert_eq!(is_pq_coin(&script), allowed.contains(&byte));
        }
    }
    for len in 0..=40 {
        let mut script = good.clone();
        script.resize(len, 0x61);
        assert_eq!(two(&script), len == 35, "{len} bytes");
    }
    let mut data_push = good.clone();
    data_push.splice(33..34, [0x01, 0x02]);
    assert!(!two(&data_push));
    let mut p2sh = vec![0xa9, 0x14];
    p2sh.extend_from_slice(&[0x33; 20]);
    p2sh.push(0x87);
    assert_eq!(roles(&[&p2sh, &p2sh], &[false, true]), [NoRole; 2]);

    // The transaction and its coins.
    let (transaction, spent) = spend(&[a, a, other], &[&[0x51], &[], &[0x51]]);
    assert_eq!(
        pq_share_roles(&transaction, &spent),
        Some(vec![Leader, Member, NoRole])
    );
    assert_eq!(pq_share_roles(&transaction, &[]), None);
    assert_eq!(pq_share_roles(&transaction, &spent[..2]), None);
    let mut more = spent.clone();
    more.push(spent[1].clone());
    assert_eq!(pq_share_roles(&transaction, &more), None);

    // A coinbase input, alone or among others.
    let coinbase = transparent::Input::Coinbase {
        height: Height(1),
        data: Vec::new(),
        sequence: 0,
    };
    let mut with_coinbase = transaction.clone();
    inputs_of(&mut with_coinbase)[2] = coinbase.clone();
    assert_eq!(pq_share_roles(&with_coinbase, &spent), None);
    let mut only_coinbase = transaction.clone();
    *inputs_of(&mut only_coinbase) = vec![coinbase];
    assert_eq!(pq_share_roles(&only_coinbase, &spent[..1]), None);

    // v4 of the Sapling and the Yugen version group only.
    let Transaction::V4 {
        inputs,
        outputs,
        lock_time,
        expiry_height,
        ..
    } = transaction.clone()
    else {
        panic!("a v4 transaction");
    };
    let yugen = Transaction::V4 {
        inputs: inputs.clone(),
        outputs: outputs.clone(),
        lock_time,
        expiry_height,
        joinsplit_data: None,
        sapling_shielded_data: None,
        yugen: Some(Box::new(YugenField::default())),
    };
    assert_eq!(
        pq_share_roles(&yugen, &spent),
        Some(vec![Leader, Member, NoRole])
    );
    let others = [
        Transaction::V1 {
            inputs: inputs.clone(),
            outputs: outputs.clone(),
            lock_time,
        },
        Transaction::V2 {
            inputs: inputs.clone(),
            outputs: outputs.clone(),
            lock_time,
            joinsplit_data: None,
        },
        Transaction::V3 {
            inputs: inputs.clone(),
            outputs: outputs.clone(),
            lock_time,
            expiry_height,
            joinsplit_data: None,
        },
        Transaction::V5 {
            network_upgrade: NetworkUpgrade::Nu5,
            lock_time,
            expiry_height,
            inputs,
            outputs,
            sapling_shielded_data: None,
            orchard_shielded_data: None,
        },
    ];
    for other in others {
        assert_eq!(pq_share_roles(&other, &spent), None, "v{}", other.version());
    }
}

/// While shared signatures are not built no transaction has a role and the precheck lets every
/// input run: the switch of this build, and a switch that says no.
#[test]
fn not_built_no_role_and_no_precheck() {
    let a = pq_script(1, 2);
    let (transaction, spent) = spend(&[&a, &a], &[&[0x51], &[]]);
    let check = || {
        assert_eq!(pq_share_roles(&transaction, &spent), None);
        for role in [NoRole, Leader, Member] {
            assert_eq!(precheck(&[], &a, Flags::Pq, role), PqPrecheck::Continue);
            assert_eq!(precheck(&[0x61], &a, Flags::Pq, role), PqPrecheck::Continue);
        }
        let cached = cached(&transaction, &spent, NetworkUpgrade::PqReady);
        assert_eq!(cached.pq_share_roles, None);
        assert_eq!(verdicts(&cached, &pq_context())[1], STACK);
    };
    if !PqFeature::Shared.is_built() {
        check();
    }
    let _built = built(false);
    check();
}

/// ycash6's `precheck` test: every answer, for every role.
#[test]
fn precheck_table() {
    let _built = built(true);
    let (pq, other) = (pq_script(1, 2), vec![0x51]);
    let (empty, push, no_push): (&[u8], &[u8], &[u8]) = (&[], &[0x51], &[0x61]);
    let refuse_shared = PqPrecheck::Refuse(Error::PqShared);
    let refuse_push_only = PqPrecheck::Refuse(Error::Interpreter {
        component: script::ComponentType::Sig,
        error: script::Error::SigPushOnly,
    });
    for role in [NoRole, Leader, Member] {
        assert_eq!(
            precheck(empty, &pq, Flags::Pq, role),
            if role == Member {
                PqPrecheck::Accept
            } else {
                refuse_shared.clone()
            }
        );
        assert_eq!(
            precheck(empty, &pq, Flags::PqFalcon | Flags::Vault, role),
            PqPrecheck::Continue
        );
        assert_eq!(
            precheck(empty, &other, Flags::Pq, role),
            PqPrecheck::Continue
        );
        assert_eq!(precheck(push, &pq, Flags::Pq, role), PqPrecheck::Continue);
        assert_eq!(
            precheck(no_push, &pq, Flags::Pq, role),
            if role == Leader {
                refuse_push_only.clone()
            } else {
                PqPrecheck::Continue
            }
        );
        assert_eq!(
            precheck(no_push, &pq, Flags::empty(), role),
            PqPrecheck::Continue
        );
        // `OP_RESERVED` counts as a push, a push cut short does not.
        assert_eq!(
            precheck(&[0x50], &pq, Flags::Pq, role),
            PqPrecheck::Continue
        );
        assert_eq!(
            precheck(&[0x02, 0x00], &pq, Flags::Pq, role),
            if role == Leader {
                refuse_push_only.clone()
            } else {
                PqPrecheck::Continue
            }
        );
    }
    assert_eq!(
        script_error_string(&Error::Interpreter {
            component: script::ComponentType::Sig,
            error: script::Error::SigPushOnly,
        }),
        PUSH_ONLY
    );
    assert_eq!(script_error_string(&Error::PqShared), SHARED);
}

/// The first valid group of `scheme` in the file with two inputs and nothing else.
fn two_coin_group<'a>(vectors: &'a Value, scheme: &str) -> Case<'a> {
    vectors["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .map(Case::new)
        .find(|case| {
            case.name.starts_with(scheme)
                && case.valid
                && case.roles == [Leader, Member]
                && case.upgrade == NetworkUpgrade::PqReady
                && !case.has("STRICTENC")
        })
        .expect("a valid group of two")
}

/// The index of the hash-type byte of a post-quantum scriptSig: the last byte of the last
/// signature chunk, before the first count.
fn hash_type_at(script_sig: &[u8]) -> usize {
    let mut at = 0;
    loop {
        let (header, len) = match script_sig[at] {
            len @ 0x01..=0x4b => (1, usize::from(len)),
            0x4c => (2, usize::from(script_sig[at + 1])),
            0x4d => (
                3,
                usize::from(u16::from_le_bytes([script_sig[at + 1], script_sig[at + 2]])),
            ),
            0x51..=0x60 => return at - 1,
            other => panic!("opcode {other:#04x} in a post-quantum scriptSig"),
        };
        at += header + len;
    }
}

/// A leader is judged by the whole byte 0x11 and by the message of its own branch id, and a
/// member needs no script of its own: it stays valid beside a leader that fails.
#[test]
fn a_leader_needs_the_byte_and_the_branch_id() {
    let vectors = vectors();
    let _built = built(true);
    for scheme in ["slh-dsa", "fn-dsa"] {
        let case = two_coin_group(&vectors, scheme);
        let context = case.context();
        assert_eq!(verdicts(&case.cached(), &context), ["", ""], "{scheme}");

        let at = hash_type_at(script_sig(&case.transaction, 0));
        assert_eq!(script_sig(&case.transaction, 0)[at], 0x11);
        for byte in 0..=u8::MAX {
            if byte == 0x11 {
                continue;
            }
            let mut transaction = case.transaction.clone();
            let mut changed = script_sig(&transaction, 0).to_vec();
            changed[at] = byte;
            set_script_sig(&mut transaction, 0, &changed);
            let cached = cached(&transaction, &case.spent, case.upgrade);
            assert_eq!(roles_of(&cached), [Leader, Member]);
            assert_eq!(
                verdicts(&cached, &context),
                [EVAL_FALSE, ""],
                "{scheme} {byte:#04x}"
            );
            // The relay flag changes nothing for a leader.
            let mut strict = context.clone();
            strict.policy_flags = Flags::StrictEnc;
            assert_eq!(
                verdicts(&cached, &strict),
                [EVAL_FALSE, ""],
                "{scheme} {byte:#04x}"
            );
        }

        // The cache of another upgrade has another message.
        for upgrade in [NetworkUpgrade::Vault, NetworkUpgrade::Canopy] {
            let cached = cached(&case.transaction, &case.spent, upgrade);
            assert_eq!(
                verdicts(&cached, &context),
                [EVAL_FALSE, ""],
                "{scheme} {upgrade:?}"
            );
        }
    }
}

/// A v4 transaction id covers the scriptSigs: the same coins signed one by one, or with another
/// leader signature, are another transaction. So nothing that is kept under a transaction id or
/// a Merkle root (the block verifier's prepared candidates) can serve another signature layout.
#[test]
fn the_transaction_id_covers_the_script_sigs() {
    let vectors = vectors();
    let case = two_coin_group(&vectors, "fn-dsa");
    let id = case.transaction.hash();

    let mut one_by_one = case.transaction.clone();
    let leader = script_sig(&case.transaction, 0).to_vec();
    set_script_sig(&mut one_by_one, 1, &leader);
    assert_ne!(one_by_one.hash(), id);

    let mut other_signature = case.transaction.clone();
    let mut changed = leader.clone();
    changed[5] ^= 1;
    set_script_sig(&mut other_signature, 0, &changed);
    assert_ne!(other_signature.hash(), id);

    let mut no_leader = case.transaction.clone();
    set_script_sig(&mut no_leader, 0, &[]);
    assert_ne!(no_leader.hash(), id);
}

/// A bundled Yugen deposit of two Falcon coins of one address cannot share: its checker has no
/// role and allows the hash type 0x01 only. Refused when the second scriptSig is empty, when
/// both are, and when the first signature ends in 0x11. The state's deposit check turns every
/// such error into `bad-yugen-bundle-deposit-script`.
#[test]
fn a_yugen_deposit_cannot_share() {
    let vectors = vectors();
    let case = two_coin_group(&vectors, "fn-dsa");
    let coin = case.spent[0].lock_script.as_raw_bytes();
    assert_eq!(coin, case.spent[1].lock_script.as_raw_bytes());
    let shared = script_sig(&case.transaction, 0).to_vec();
    // The message the vector's signature signs stands in for the deposit's own message.
    let message = {
        let _built = built(true);
        case.cached()
            .sighasher()
            .pq_shared_sighash(coin)
            .expect("the group's message")
            .0
    };
    let sighash = |_: &[u8]| message;
    let flags = deposit_script_flags(&testnet(true), Height(HEIGHT));
    let deposit = |script_sig: &[u8]| {
        verify_deposit_input(script_sig, coin, flags, &sighash)
            .map_err(|error| script_error_string(&error))
    };
    let mut ordinary = shared.clone();
    ordinary[hash_type_at(&shared)] = 0x01;

    for answer in [true, false] {
        let _built = built(answer);
        // Signed one by one, each with the hash type 0x01: accepted.
        assert_eq!(deposit(&ordinary), Ok(()));
        // The second scriptSig empty, or both.
        assert_eq!(deposit(&[]), Err(STACK));
        // The first signature ends in 0x11: no hash type under the deposit's STRICTENC.
        assert_eq!(deposit(&shared), Err(HASH_TYPE));
    }
}

/// Eight times the inputs, all of other addresses or all of one: about eight times the work. A
/// pair loop needs 64 times.
#[test]
fn work_is_linear() {
    let _built = built(true);
    let cost = |count: usize, one_address: bool| {
        let scripts: Vec<Vec<u8>> = (0..count)
            .map(|index| {
                let mut script = pq_script(0x42, 2);
                if !one_address {
                    let index = u32::try_from(index).expect("few inputs");
                    script[1..5].copy_from_slice(&index.to_le_bytes());
                }
                script
            })
            .collect();
        let scripts: Vec<&[u8]> = scripts.iter().map(|script| &script[..]).collect();
        let mut script_sigs: Vec<&[u8]> = vec![&[]; count];
        script_sigs[0] = &[0x51];
        let (transaction, spent) = spend(&scripts, &script_sigs);
        (0..5)
            .map(|_| {
                let start = Instant::now();
                assert_eq!(pq_share_roles(&transaction, &spent).is_some(), one_address);
                start.elapsed()
            })
            .min()
            .expect("five runs")
            .as_secs_f64()
            .max(1e-6)
    };
    for one_address in [false, true] {
        let (small, large) = (cost(5_000, one_address), cost(40_000, one_address));
        assert!(large < 28.0 * small, "{one_address}: {small} s, {large} s");
    }
}

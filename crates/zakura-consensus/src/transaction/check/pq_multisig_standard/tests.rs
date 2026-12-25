// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! The relay policy of Falcon multisig against the two vector files ycash6 tests
//! (`testdata/yellowback/pq_multisig_static.json` and `pq_multisig_spends.json`, checked against
//! `PIN` first), and the edges of each rule.
//!
//! Of the static file this replays `sigops`, `dust`, of `policies` the fields `standard` and
//! `sigops`, and of `constants` `maxstandardscriptsig`, `maxstandardk`, `hashtype` and
//! `branchids`. The forms, keys and addresses are replayed in `zakura-chain`
//! `transparent/pq_multisig/tests.rs`, whose header lists what no test of kogany replays (the
//! wallet and container rows) and why.
//!
//! The spend rows are replayed twice: [`spend_rows_static_replay`] decides what needs no
//! interpreter, and [`spend_rows_interpreter_replay`] runs every row through the script
//! verifier. The second is ignored until the forked interpreter evaluates `0xc3`;
//! [`spend_rows_decided_without_the_opcode`] runs its harness today on the rows that never
//! evaluate it, and [`no_multisig_spend_verifies_while_not_built`] holds the one-commit rule.

use std::sync::Arc;

use serde_json::Value;
use sha2::{Digest, Sha256};
use zakura_chain::{
    amount::Amount,
    block::Height,
    parameters::{
        testnet::{self, ConfiguredActivationHeights},
        Network, NetworkUpgrade,
    },
    serialization::ZcashDeserializeInto,
    transparent::pq_multisig::{
        pq_multisig_policy_hash, PqMultisigPolicy, PQ_MULTISIG_CHUNK_SIZES,
    },
};
use zakura_script::{script_error_string, CachedFfiTransaction, ScriptContext};
use zcash_script::{
    interpreter::{Error as InterpreterError, Flags},
    opcode,
    script::Error as ScriptError,
    signature,
};

use super::*;
use crate::transaction::check::ycash_standard;

// ---- the pinned vectors ---------------------------------------------------------------------

/// A vector file of `testdata/yellowback`, after checking its SHA-256 against `PIN`.
fn load_pinned(name: &str, format: &str) -> Value {
    let dir =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/yellowback");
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
    assert_eq!(vectors["format"].as_str(), Some(format));
    vectors
}

fn load_static() -> Value {
    load_pinned("pq_multisig_static.json", "ycash-pq-multisig-static-1")
}

fn load_spends() -> Vec<Value> {
    let vectors = load_pinned("pq_multisig_spends.json", "ycash-pq-multisig-spends-1");
    let spends = vectors["spends"].as_array().expect("spends").clone();
    assert_eq!(spends.len(), 104);
    spends
}

fn rows<'a>(vectors: &'a Value, key: &str) -> &'a Vec<Value> {
    vectors[key]
        .as_array()
        .unwrap_or_else(|| panic!("{key} is an array"))
}

fn str_field<'a>(row: &'a Value, key: &str) -> &'a str {
    row[key]
        .as_str()
        .unwrap_or_else(|| panic!("{key} is a string"))
}

fn hex_field(row: &Value, key: &str) -> Vec<u8> {
    hex::decode(str_field(row, key)).unwrap_or_else(|_| panic!("{key} is hex"))
}

fn int_field(row: &Value, key: &str) -> u64 {
    row[key]
        .as_u64()
        .unwrap_or_else(|| panic!("{key} is a number"))
}

// ---- scripts and transactions ---------------------------------------------------------------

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

/// A policy of `n` ascending key hashes that needs `k` signers. Not checked.
fn raw_policy(k: u8, n: u8) -> Vec<u8> {
    let mut policy = vec![k, n];
    for i in 0..n {
        policy.extend_from_slice(&[i.saturating_add(1); 32]);
    }
    policy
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

/// The multisig output script of `policy`.
fn output_script(policy: &[u8]) -> Vec<u8> {
    let mut script = vec![0x20];
    script.extend_from_slice(&pq_multisig_policy_hash(policy));
    script.extend_from_slice(&[0x52, 0xc3]);
    script
}

fn p2sh_of(redeem: &[u8]) -> Vec<u8> {
    let mut script = vec![0xa9, 0x14];
    script.extend_from_slice(&kogany_vault::template::hash160(redeem));
    script.push(0x87);
    script
}

fn output(value: u64, script: &[u8]) -> transparent::Output {
    transparent::Output {
        value: Amount::try_from(value).expect("a valid amount"),
        lock_script: transparent::Script::new(script),
    }
}

/// `tx` with the scriptSig of input `n_in` replaced.
fn with_script_sig(mut tx: Transaction, n_in: usize, script_sig: &[u8]) -> Transaction {
    let Transaction::V4 { inputs, .. } = &mut tx else {
        panic!("the vector transactions are version 4");
    };
    let transparent::Input::PrevOut { unlock_script, .. } = &mut inputs[n_in] else {
        panic!("the vector transactions spend coins");
    };
    *unlock_script = transparent::Script::new(script_sig);
    tx
}

/// The one-input and the two-input transaction of the spend vectors. The file is read, hashed
/// and parsed once for the whole test binary.
fn vector_txs() -> (Transaction, Transaction) {
    static TXS: std::sync::OnceLock<(Transaction, Transaction)> = std::sync::OnceLock::new();
    TXS.get_or_init(|| {
        let spends = load_spends();
        let parse = |name: &str| -> Transaction {
            let row = spends
                .iter()
                .find(|row| row["name"] == name)
                .unwrap_or_else(|| panic!("the row {name}"));
            hex_field(row, "tx")
                .zcash_deserialize_into()
                .expect("the vector transaction parses")
        };
        (parse("2-of-3, signers 1 2"), parse("two inputs, input 1"))
    })
    .clone()
}

/// A coinbase transaction whose input carries `data`, with a coin of `script` beside it that no
/// coinbase has.
fn coinbase_with(data: &[u8], script: &[u8]) -> (Transaction, Vec<transparent::Output>) {
    let mut tx = vector_txs().0;
    let Transaction::V4 { inputs, .. } = &mut tx else {
        panic!("the vector transactions are version 4");
    };
    inputs[0] = transparent::Input::Coinbase {
        height: Height(1),
        data: data.to_vec(),
        sequence: u32::MAX,
    };
    assert!(tx.is_coinbase());
    (tx, vec![output(1, script)])
}

/// A transaction with one input that has `script_sig` and spends `script`, and its coin.
fn spend_of(script_sig: &[u8], script: &[u8]) -> (Transaction, Vec<transparent::Output>) {
    (
        with_script_sig(vector_txs().0, 0, script_sig),
        vec![output(100_000_000, script)],
    )
}

fn count(script_sig: &[u8], script: &[u8]) -> u32 {
    let (tx, spent) = spend_of(script_sig, script);
    pq_sig_op_count(&tx, &spent)
}

// ---- pq_multisig_static.json ----------------------------------------------------------------

/// `SIGHASH_ALL`, the one hash type of a multisig signature.
const SIGHASH_ALL: u8 = 0x01;

/// The relay constants of the file, and the branch IDs its spend rows are signed for.
#[test]
fn constants_are_the_files() {
    let vectors = load_static();
    let constants = &vectors["constants"];
    assert_eq!(
        int_field(constants, "maxstandardscriptsig"),
        u64::try_from(MAX_STANDARD_PQ_SCRIPTSIG).expect("small")
    );
    assert_eq!(
        int_field(constants, "maxstandardk"),
        u64::try_from(MAX_STANDARD_PQ_MULTISIG_K).expect("small")
    );
    assert_eq!(int_field(constants, "hashtype"), u64::from(SIGHASH_ALL));
    let network = replay_network();
    let branch_ids: Vec<String> = [NetworkUpgrade::PqReady, NetworkUpgrade::Vault]
        .into_iter()
        .map(|nu| {
            let id = nu.branch_id_on(&network).expect("a branch ID");
            format!("{:08x}", u32::from(id))
        })
        .collect();
    let file: Vec<&str> = rows(constants, "branchids")
        .iter()
        .map(|id| id.as_str().expect("a branch ID"))
        .collect();
    // The third is Yugen's: no spend row is signed for it.
    assert_eq!(file.len(), 3);
    assert_eq!(file[..2], branch_ids[..]);
}

/// Every `sigops` row gives the file's count.
#[test]
fn sigops_rows_replay() {
    let vectors = load_static();
    let sigops = rows(&vectors, "sigops");
    assert_eq!(sigops.len(), 14);
    for row in sigops {
        assert_eq!(
            u64::from(count(
                &hex_field(row, "scriptSig"),
                &hex_field(row, "scriptPubKey")
            )),
            int_field(row, "sigops"),
            "{}",
            row["name"]
        );
    }
}

/// Every `policies` row: the blank spend of the policy is standard or not as the file says, and
/// costs the file's sigops; the output has the multisig dust limit.
#[test]
fn policy_rows_relay_rules() {
    let vectors = load_static();
    let policies = rows(&vectors, "policies");
    assert_eq!(policies.len(), 13);
    let mut standard = 0;
    for row in policies {
        let name = str_field(row, "name");
        let k = usize::try_from(int_field(row, "k")).expect("small");
        let script_sig = blank_script_sig(k, &hex_field(row, "policy"));
        let script = hex_field(row, "script");
        let want = row["standard"].as_bool().expect("standard");
        assert_eq!(is_standard_input(&script_sig), want, "{name}");
        standard += u32::from(want);
        assert_eq!(
            u64::from(count(&script_sig, &script)),
            int_field(row, "sigops"),
            "{name}"
        );
        assert_eq!(dust_threshold(&output(1, &script)), Some(2_541), "{name}");
    }
    assert_eq!(standard, 12, "all but 6-of-16");
}

/// Every `dust` row, and the output the limit belongs to.
#[test]
fn dust_rows_replay() {
    let vectors = load_static();
    let dust = rows(&vectors, "dust");
    assert_eq!(dust.len(), 3);
    for row in dust {
        assert_eq!(
            dust_threshold_at(int_field(row, "rate")),
            int_field(row, "zatoshi"),
            "{row}"
        );
    }
    // 3 x fee(44 + 8,435) at 100 zatoshi per 1,000 bytes
    assert_eq!(dust_threshold_at(100), 3 * (100 * (44 + 8_435) / 1_000));
    assert_eq!(dust_threshold_at(100), 2_541);

    let multisig = output(2_541, &output_script(&raw_policy(1, 2)));
    assert_eq!(dust_threshold(&multisig), Some(2_541));
    // The limit is the multisig output's alone, and not the 600 of a 148-byte spend.
    let mut single = multisig.lock_script.as_raw_bytes().to_vec();
    single[34] = 0xc2;
    assert_eq!(dust_threshold(&output(1, &single)), None);
    assert_eq!(dust_threshold(&output(1, &p2sh_of(&[0x51]))), None);
    assert_eq!(dust_threshold(&output(1, &[])), None);
    assert!(ycash_standard::dust_threshold(&multisig) < 2_541);
}

// ---- the input ------------------------------------------------------------------------------

/// The input rule, one fault at a time beside an accepted spend.
#[test]
fn standard_input_edges() {
    let policy = raw_policy(2, 3);
    let good = blank_script_sig(2, &policy);
    assert!(is_standard_input(&good));

    // the number of pushes: 4k and 4k + 2, by an empty push, a number and a signer
    assert!(!is_standard_input(&[&[0x00][..], &good[..]].concat()));
    assert!(!is_standard_input(&[&[0x51][..], &good[..]].concat()));
    assert!(!is_standard_input(&blank_script_sig(1, &policy)));
    assert!(!is_standard_input(&blank_script_sig(3, &policy)));
    assert!(!is_standard_input(&push(&policy)));
    let short: Vec<u8> = good[push(&[0; 520]).len()..].to_vec();
    assert!(!is_standard_input(&short), "one push less");
    // k is the policy's: the same pushes under k = 1 and k = 3 are too many and too few
    assert!(!is_standard_input(&blank_script_sig(2, &raw_policy(1, 3))));
    assert!(!is_standard_input(&blank_script_sig(2, &raw_policy(3, 3))));
    assert!(is_standard_input(&blank_script_sig(3, &raw_policy(3, 3))));

    // the policy: malformed, or not the last push
    assert!(!is_standard_input(&blank_script_sig(2, &raw_policy(0, 3))));
    assert!(!is_standard_input(&blank_script_sig(2, &raw_policy(4, 3))));
    assert!(!is_standard_input(&blank_script_sig(
        2,
        &policy[..policy.len() - 1]
    )));
    let mut swapped = push(&policy);
    swapped.extend_from_slice(&good[..good.len() - push(&policy).len()]);
    assert!(!is_standard_input(&swapped));

    // only pushes
    let mut with_nop = good.clone();
    with_nop[0] = 0x61;
    assert!(!is_standard_input(&with_nop));
    assert!(!is_standard_input(&good[..good.len() - 1]), "cut short");
    assert!(!is_standard_input(&[]));
    // a push cut short after a whole spend fails `EvalScript`: the stack before it is not kept
    assert!(!is_standard_input(&[&good[..], &[0x05, 0x00]].concat()));
    assert!(!is_standard_input(&[&good[..], &[0x4c]].concat()));
    assert!(!is_standard_input(
        &[&good[..], &[0x4e, 0x01, 0x00, 0x00]].concat()
    ));
    // An opcode that is no push after a whole spend. ycash6's `AreInputsStandard` branch
    // alone would run the OP_NOP and pass; its `IsStandardTx` refuses the transaction before
    // it (`scriptsig-not-pushonly`), and so does kogany's. This function refuses by itself.
    let nop_last = [&good[..], &[0x61]].concat();
    assert!(!is_standard_input(&nop_last));
    assert_eq!(
        ycash_standard::standard_script_sigs(
            &with_script_sig(vector_txs().0, 0, &nop_last),
            &replay_network(),
            Height(PQREADY),
        ),
        Err((0, ycash_standard::NonStandardReason::ScriptSigNotPushOnly))
    );

    // the stack is the one EvalScript builds (ycash6 `AreInputsStandard`): a push above 520
    // bytes or an OP_RESERVED among the 4k + 1 fails there, whatever the count says
    let rest = &good[push(&[0; 520]).len()..];
    assert!(is_standard_input(&[&push(&[0; 520])[..], rest].concat()));
    assert!(!is_standard_input(&[&push(&[0; 521])[..], rest].concat()));
    assert!(
        is_standard_input(&[&[0x4f][..], rest].concat()),
        "OP_1NEGATE"
    );
    assert!(!is_standard_input(&[&[0x50][..], rest].concat()));
    let before_policy = good.len() - push(&policy).len();
    let mut reserved_last = good[push(&[0; 520]).len()..before_policy].to_vec();
    reserved_last.push(0x50);
    reserved_last.extend_from_slice(&push(&policy));
    assert!(!is_standard_input(&reserved_last), "OP_RESERVED mid-way");
    // a policy cannot be above 520 bytes (16 keys are 514), and an OP_n is none
    assert!(!is_standard_input(&blank_script_sig(1, &raw_policy(1, 17))));
    assert!(!is_standard_input(&[&good[..], &[0x51]].concat()));

    // the size: 9,000 bytes pass and 9,001 do not, with no push above 520 bytes: 16 signers
    // of a 16-key policy, pushes of 520 bytes, of nothing and one that fills up
    let policy = raw_policy(16, 16);
    let sized = |fill: usize| {
        let mut script_sig = Vec::new();
        for _ in 0..16 {
            script_sig.extend(push(&[0; 520]));
        }
        script_sig.extend(push(&vec![0; fill]));
        script_sig.extend(vec![0x00; 47]);
        script_sig.extend(push(&policy));
        script_sig
    };
    let at_limit = sized(67);
    assert_eq!(at_limit.len(), MAX_STANDARD_PQ_SCRIPTSIG);
    assert!(is_standard_input(&at_limit));
    let above = sized(68);
    assert_eq!(above.len(), MAX_STANDARD_PQ_SCRIPTSIG + 1);
    assert!(!is_standard_input(&above));
    // the size is a test of its own: without it the 9,001 bytes have a good stack
    assert!(ycash_standard::push_only_stack(&above).is_some_and(|stack| stack.len() == 65));
    // 6 signers never fit
    for n in 6..=16 {
        let script_sig = blank_script_sig(6, &raw_policy(6, n));
        assert!(script_sig.len() > MAX_STANDARD_PQ_SCRIPTSIG);
        assert!(!is_standard_input(&script_sig), "6 of {n}");
    }
    // every k up to 5 does, with every n
    for n in 1..=16u8 {
        for k in 1..=n.min(5) {
            assert!(
                is_standard_input(&blank_script_sig(usize::from(k), &raw_policy(k, n))),
                "{k} of {n}"
            );
        }
    }
}

// ---- sigops ---------------------------------------------------------------------------------

/// The count of one script: 20 for each `0xc2`, 320 for each `0xc3`, pushes skipped.
#[test]
fn sig_op_count_of_a_script() {
    assert_eq!(PQ_MULTISIG_SIGOP_COST, 320);
    assert_eq!(pq_sig_op_count_script(&[]), 0);
    assert_eq!(pq_sig_op_count_script(&[0xc3]), 320);
    assert_eq!(pq_sig_op_count_script(&[0xc2]), 20);
    assert_eq!(pq_sig_op_count_script(&[0xc3, 0xc2, 0xc3]), 660);
    assert_eq!(pq_sig_op_count_script(&[0xc1, 0xc4, 0xae, 0xac]), 0);
    // inside a push, of each width
    assert_eq!(pq_sig_op_count_script(&[0x01, 0xc3]), 0);
    assert_eq!(pq_sig_op_count_script(&[0x4c, 0x01, 0xc3]), 0);
    assert_eq!(pq_sig_op_count_script(&[0x4d, 0x01, 0x00, 0xc3]), 0);
    assert_eq!(
        pq_sig_op_count_script(&[0x4e, 0x01, 0x00, 0x00, 0x00, 0xc3]),
        0
    );
    // PUSHDATA4 is read as a push: the opcode after its one byte counts
    assert_eq!(
        pq_sig_op_count_script(&[0x4e, 0x01, 0x00, 0x00, 0x00, 0x00, 0xc3]),
        320
    );
    assert_eq!(
        pq_sig_op_count_script(&[0x4e, 0x01, 0x00, 0x00, 0x00, 0x00, 0xc2]),
        20
    );
    assert_eq!(pq_sig_op_count_script(&[0x01, 0xc3, 0xc3]), 320);
    // not executed
    assert_eq!(pq_sig_op_count_script(&[0x00, 0x63, 0xc3, 0x68, 0x51]), 320);
    // up to the first opcode that does not parse
    assert_eq!(pq_sig_op_count_script(&[0xc3, 0x02, 0xc3]), 320);
    assert_eq!(pq_sig_op_count_script(&[0x02, 0xc3, 0xc3]), 0);
    // the output itself: one 0xc3, the hash is a push
    assert_eq!(
        pq_sig_op_count_script(&[&[0x20][..], &[0xc3; 32], &[0x52, 0xc3]].concat()),
        320
    );
}

/// The count of a transaction's inputs.
#[test]
fn sig_op_count_of_inputs() {
    // 20k replaces the 320 of the output, for the k of the policy
    for n in 1..=16u8 {
        for k in 1..=n {
            let policy = raw_policy(k, n);
            let script = output_script(&policy);
            assert_eq!(
                count(&push(&policy), &script),
                20 * u32::from(k),
                "{k} of {n}"
            );
            assert_eq!(
                count(&blank_script_sig(usize::from(k), &policy), &script),
                20 * u32::from(k)
            );
        }
    }
    let policy = raw_policy(2, 3);
    let script = output_script(&policy);
    // the policy is not checked against the output's hash: the script check does that
    assert_eq!(count(&push(&raw_policy(1, 1)), &script), 20);
    // no well-formed policy in the last push: the flat 320
    for script_sig in [
        Vec::new(),
        push(&raw_policy(0, 3)),
        push(&raw_policy(4, 3)),
        [&push(&policy)[..], &[0x00]].concat(),
        [&push(&policy)[..], &[0x52]].concat(),
        push(&policy[..policy.len() - 1]),
    ] {
        assert_eq!(
            count(&script_sig, &script),
            320,
            "{}",
            hex::encode(&script_sig)
        );
    }
    // The size of a push does not matter (ycash6 `PQMultisigInputSigOps`: "the scriptSig may
    // have any form"): a push above 520 bytes, which the input rule refuses, still gives 20k.
    let one = raw_policy(1, 1);
    let large = [
        &[0x4d, 0x09, 0x02][..],
        &[0; 521],
        &[0x00, 0x00, 0x00],
        &push(&one),
    ]
    .concat();
    assert!(!is_standard_input(&large));
    assert_eq!(count(&large, &output_script(&one)), 20);
    let large4 = [
        &[0x4e, 0x09, 0x02, 0x00, 0x00][..],
        &[0; 521],
        &push(&raw_policy(3, 3)),
    ]
    .concat();
    assert_eq!(count(&large4, &script), 60);
    // not only pushes: 320, and the scriptSig's own opcodes on top
    assert_eq!(
        count(&[&[0x61][..], &push(&policy)[..]].concat(), &script),
        320
    );
    assert_eq!(
        count(&[&[0xc2][..], &push(&policy)[..]].concat(), &script),
        340
    );
    assert_eq!(
        count(&[&[0xc3][..], &push(&policy)[..]].concat(), &script),
        640
    );

    // another script: every opcode flat, whatever the scriptSig says
    let longer = [&script[..], &[0x69, 0x51]].concat();
    assert_eq!(count(&push(&policy), &longer), 320);
    let mut single = script.clone();
    single[34] = 0xc2;
    assert_eq!(count(&push(&policy), &single), 20);

    // P2SH: the redeem script is the last push of a push-only scriptSig
    let redeem = [0x51, 0xc3];
    assert_eq!(count(&push(&redeem), &p2sh_of(&redeem)), 320);
    assert_eq!(count(&push(&[0xc3, 0xc2, 0xc3]), &p2sh_of(&redeem)), 660);
    assert_eq!(
        count(
            &[&[0x61][..], &push(&redeem)[..]].concat(),
            &p2sh_of(&redeem)
        ),
        0
    );
    // OP_16 and OP_RESERVED are pushes to this test, the first opcode above them is not
    assert_eq!(
        count(&[0x60, 0x02, 0x51, 0xc3], &p2sh_of(&redeem)),
        320,
        "OP_16"
    );
    assert_eq!(count(&[0x50, 0x02, 0x51, 0xc3], &p2sh_of(&redeem)), 320);
    assert_eq!(count(&[0x61, 0x02, 0x51, 0xc3], &p2sh_of(&redeem)), 0);
    assert_eq!(count(&[0x52], &p2sh_of(&redeem)), 0);
    assert_eq!(count(&[], &p2sh_of(&redeem)), 0);
    // a multisig output is no P2SH coin: its last push is never counted as a script
    assert_eq!(count(&push(&output_script(&policy)), &script), 320);
    // not P2SH: the last push is data
    assert_eq!(count(&push(&redeem), &[0x51]), 0);

    // inputs add up; an input without its coin counts its scriptSig only; a coinbase counts 0
    let (_, two) = vector_txs();
    let two = with_script_sig(two, 0, &push(&policy));
    let two = with_script_sig(
        two,
        1,
        &[&[0xc2][..], &push(&raw_policy(3, 3))[..]].concat(),
    );
    let coins = vec![output(1, &script), output(1, &script)];
    assert_eq!(pq_sig_op_count(&two, &coins), 40 + 20 + 320);
    assert_eq!(pq_sig_op_count(&two, &coins[..1]), 40 + 20);
    assert_eq!(pq_sig_op_count(&two, &[]), 20);
    let (coinbase, coin) = coinbase_with(&[0xc3, 0xc2], &script);
    assert_eq!(pq_sig_op_count(&coinbase, &coin), 0);
    assert_eq!(ycash_standard::pq_sig_op_count(&coinbase, &coin), 0);
}

/// A small generator of script bytes, fixed so that the test is the same on every run.
struct Bytes(u64);

impl Bytes {
    fn next(&mut self) -> u8 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0.to_be_bytes()[0]
    }

    /// A script of up to 80 bytes, biased to opcodes that matter here, without the byte 0xc3.
    fn script(&mut self) -> Vec<u8> {
        let len = usize::from(self.next() % 80);
        (0..len)
            .map(|_| match self.next() {
                0xc3 => 0xc2,
                byte if byte % 4 == 0 => 0xc2,
                byte if byte % 4 == 1 => byte % 6,
                byte => byte,
            })
            .collect()
    }
}

/// Where no script holds the byte `0xc3` the count is today's
/// ([`ycash_standard::pq_sig_op_count`]), so only multisig changes when this one takes its place.
#[test]
fn sig_op_count_is_todays_without_0xc3() {
    let mut bytes = Bytes(0x5eed);
    let mut nonzero = 0;
    for round in 0..4_000 {
        let script_sig = if round % 3 == 0 {
            push(&bytes.script())
        } else {
            bytes.script()
        };
        let script = match round % 4 {
            0 => p2sh_of(&[0x51]),
            1 => [&[0x20][..], &[0x11; 32], &[0x52, 0xc2]].concat(),
            _ => bytes.script(),
        };
        assert_eq!(
            pq_sig_op_count_script(&script),
            ycash_standard::pq_sig_op_count_script(&script),
            "{}",
            hex::encode(&script)
        );
        let (tx, spent) = spend_of(&script_sig, &script);
        let want = ycash_standard::pq_sig_op_count(&tx, &spent);
        assert_eq!(
            pq_sig_op_count(&tx, &spent),
            want,
            "{} {}",
            hex::encode(&script_sig),
            hex::encode(&script)
        );
        assert_eq!(
            pq_sig_op_count(&tx, &[]),
            ycash_standard::pq_sig_op_count(&tx, &[])
        );
        nonzero += u32::from(want > 0);
    }
    assert!(nonzero > 1_000, "the scripts do hold 0xc2: {nonzero}");
}

// ---- the first-use form test ----------------------------------------------------------------

/// Falcon multisig built and nothing else: the gate must ask for this feature.
fn built(feature: PqFeature) -> bool {
    feature == PqFeature::Multisig
}

/// Everything built but Falcon multisig.
fn not_built(feature: PqFeature) -> bool {
    feature != PqFeature::Multisig
}

fn has_input(script_sig: &[u8], script: &[u8]) -> bool {
    let (tx, spent) = spend_of(script_sig, script);
    has_pq_multisig_input_if(&tx, &spent, built)
}

/// The form test: `0xc3` as an opcode of a script the input runs, executed or not.
#[test]
fn multisig_input_form() {
    let policy = raw_policy(2, 3);
    let script = output_script(&policy);
    // ycash6 `pq_multisig_policy_tests.cpp` `input_form`
    assert!(has_input(
        &[],
        &[&[0x20][..], &[1; 32], &[0x52, 0xc3]].concat()
    ));

    assert!(has_input(&blank_script_sig(2, &policy), &script));
    assert!(
        has_input(&[], &[0x00, 0x63, 0xc3, 0x68, 0x51]),
        "not executed"
    );
    assert!(has_input(&[0xc3], &[0x51]), "in the scriptSig");
    assert!(
        has_input(&push(&[0x51, 0xc3]), &p2sh_of(&[0x51, 0xc3])),
        "in the redeem script"
    );
    // the redeem script is the data of the last opcode, whatever comes before it
    assert!(has_input(
        &[&[0x61][..], &push(&[0xc3])[..]].concat(),
        &p2sh_of(&[0xc3])
    ));

    // not an opcode: pushed data, and the last push of a coin that is not P2SH
    assert!(!has_input(&[], &[0x01, 0xc3]));
    assert!(!has_input(&push(&[0x51, 0xc3]), &[0x51]));
    assert!(!has_input(
        &[&push(&[0xc3])[..], &[0x61]].concat(),
        &p2sh_of(&[0xc3])
    ));
    // other opcodes
    let mut single = script.clone();
    single[34] = 0xc2;
    assert!(!has_input(&[], &single));
    assert!(!has_input(&[0xc2, 0xc4, 0xae], &[0xc0, 0xc1, 0xc2]));
    assert!(!has_input(&[], &[]));

    // a script that does not parse: 0xc2 or 0xc3 from the failing opcode on, not before it
    assert!(has_input(&[], &[0x51, 0x05, 0xc3]));
    assert!(has_input(&[], &[0x51, 0x05, 0xc2]));
    assert!(has_input(&[0x4d, 0xff, 0xff, 0xc3], &[0x51]));
    assert!(!has_input(&[], &[0x01, 0xc2, 0x05, 0x00]));
    assert!(!has_input(&[], &[0x51, 0x05, 0xc1]));
    assert!(
        has_input(&[], &[0xc3, 0x05, 0x00]),
        "before the failing opcode, as an opcode"
    );
    // a scriptSig that does not parse has no redeem script: its last good push is not one
    assert!(!has_input(&[0x01, 0xc3, 0x05, 0x00], &p2sh_of(&[0xc3])));
    assert!(has_input(&[0x01, 0xc3], &p2sh_of(&[0xc3])), "it parses");

    // P2SH is exactly 23 bytes: a9 14 <20 bytes> 87. A byte less or more is another script
    let redeem = [0x51, 0xc3];
    for hash_len in [19, 21] {
        let near = [&[0xa9, 0x14][..], &vec![0; hash_len], &[0x87]].concat();
        assert!(!has_input(&push(&redeem), &near), "{hash_len}");
        assert_eq!(count(&push(&redeem), &near), 0, "{hash_len}");
    }
    let exact = [&[0xa9, 0x14][..], &[0; 20], &[0x87]].concat();
    assert!(has_input(&push(&redeem), &exact));
    assert_eq!(count(&push(&redeem), &exact), 320);

    // an input without its coin is not looked at; any input with one is
    let (_, two) = vector_txs();
    let two = with_script_sig(two, 1, &[0xc3]);
    let coins = vec![output(1, &[0x51]), output(1, &[0x51])];
    assert!(has_pq_multisig_input_if(&two, &coins, built));
    assert!(!has_pq_multisig_input_if(&two, &coins[..1], built));
    assert!(!has_pq_multisig_input_if(&two, &[], built));
    let first = with_script_sig(vector_txs().1, 0, &[0xc3]);
    assert!(has_pq_multisig_input_if(&first, &coins[..1], built));
    // a coinbase input is not a spend
    let (coinbase, coin) = coinbase_with(&[0xc3], &script);
    assert!(!has_pq_multisig_input_if(&coinbase, &coin, built));
}

/// While Falcon multisig is not built no transaction has a multisig input, and it is not built.
#[test]
fn multisig_input_form_waits_for_the_switch() {
    let policy = raw_policy(2, 3);
    let (tx, spent) = spend_of(&blank_script_sig(2, &policy), &output_script(&policy));
    assert!(has_pq_multisig_input_if(&tx, &spent, built));
    assert!(!has_pq_multisig_input_if(&tx, &spent, not_built));
    assert!(!PqFeature::Multisig.is_built());
    assert!(!has_pq_multisig_input(&tx, &spent));
}

// ---- pq_multisig_spends.json ----------------------------------------------------------------

/// A row of the spend vectors.
struct Spend {
    name: String,
    tx: Transaction,
    n_in: usize,
    amount: u64,
    branch_id: u32,
    script: Vec<u8>,
    script_sig: Vec<u8>,
    flags: Flags,
    result: String,
}

fn flag(name: &str) -> Flags {
    match name {
        "P2SH" => Flags::P2SH,
        "CHECKLOCKTIMEVERIFY" => Flags::CHECKLOCKTIMEVERIFY,
        "PQ" => Flags::Pq,
        "PQ_FALCON" => Flags::PqFalcon,
        "STRICTENC" => Flags::StrictEnc,
        "MINIMALDATA" => Flags::MinimalData,
        "LOW_S" => Flags::LowS,
        "NULLDUMMY" => Flags::NullDummy,
        "CLEANSTACK" => Flags::CleanStack,
        "DISCOURAGE_UPGRADABLE_NOPS" => Flags::DiscourageUpgradableNOPs,
        other => panic!("flag {other}"),
    }
}

fn spends() -> Vec<Spend> {
    load_spends()
        .iter()
        .map(|row| {
            let tx: Transaction = hex_field(row, "tx")
                .zcash_deserialize_into()
                .expect("the vector transaction parses");
            assert!(matches!(tx, Transaction::V4 { .. }), "version 4");
            let n_in = usize::try_from(int_field(row, "nIn")).expect("small");
            assert!(n_in < tx.inputs().len());
            for input in tx.inputs() {
                let transparent::Input::PrevOut { unlock_script, .. } = input else {
                    panic!("no coinbase in the vectors");
                };
                assert!(unlock_script.as_raw_bytes().is_empty(), "empty in tx");
            }
            Spend {
                name: str_field(row, "name").to_owned(),
                tx,
                n_in,
                amount: int_field(row, "amount"),
                branch_id: u32::from_str_radix(str_field(row, "branchId"), 16).expect("hex"),
                script: hex_field(row, "scriptPubKey"),
                script_sig: hex_field(row, "scriptSig"),
                flags: rows(row, "flags")
                    .iter()
                    .fold(Flags::empty(), |flags, name| {
                        flags | flag(name.as_str().expect("a flag name"))
                    }),
                result: str_field(row, "result").to_owned(),
            }
        })
        .collect()
}

/// The result of a spend of an exact multisig output as far as it is decided before any key is
/// hashed (the multisig spec 3.3, steps 0 to 9), by this tree's parser, hash and sizes; `None`
/// where a key or a signature decides, or the scriptSig is more than plain pushes.
fn decided_before_keys(spend: &Spend) -> Option<&'static str> {
    let id = transparent::Script::new(&spend.script).pq_multisig_id()?;
    let tokens = kogany_vault::script::tokenize(&spend.script_sig)?;
    // Pushes of data only, none above the element limit, and no relay flag that could object.
    let relay = Flags::StrictEnc | Flags::MinimalData | Flags::CleanStack;
    if tokens
        .iter()
        .any(|token| token.op > 0x4e || token.data.len() > 520)
        || spend.flags.intersects(relay)
    {
        return None;
    }
    if !spend.flags.contains(Flags::Pq) {
        return Some("BAD_OPCODE");
    }
    // The stack is the pushes, the policy hash and the scheme.
    let Some(policy_item) = tokens.last() else {
        return Some("INVALID_STACK_OPERATION");
    };
    if !spend.flags.contains(Flags::PqFalcon) {
        return Some("PQ_SCHEME");
    }
    let Some(policy) = PqMultisigPolicy::parse(policy_item.data) else {
        return Some("PQ_MULTISIG_POLICY");
    };
    if pq_multisig_policy_hash(policy_item.data) != id.policy_hash {
        return Some("PQ_MULTISIG_HASH");
    }
    let chunks = 4 * usize::from(policy.k);
    let Some(first) = tokens.len().checked_sub(chunks + 1) else {
        return Some("INVALID_STACK_OPERATION");
    };
    let chunks = &tokens[first..tokens.len() - 1];
    if chunks
        .iter()
        .enumerate()
        .any(|(i, chunk)| chunk.data.len() != PQ_MULTISIG_CHUNK_SIZES[i % 4])
    {
        return Some("PQ_CHUNK");
    }
    if chunks
        .iter()
        .skip(1)
        .step_by(4)
        .any(|sig_end| sig_end.data.last() != Some(&SIGHASH_ALL))
    {
        return Some("SIG_HASHTYPE");
    }
    None
}

/// Every spend row, as far as no interpreter is needed: the transaction and the fields parse,
/// the output kind, the sizes of the named policies, the relay rule for the input, the sigops,
/// and ycash6's result wherever the policy, the stack or a size decides it.
#[test]
fn spend_rows_static_replay() {
    let spends = spends();
    let (mut multisig, mut decided, mut relayed, mut by_keys) = (0, 0, 0, 0);
    let mut results = std::collections::BTreeMap::<&str, u32>::new();
    for spend in &spends {
        let name = &spend.name;
        assert!(
            matches!(spend.branch_id, 0x5051_5231 | 0x6d5b_7a31),
            "{name}"
        );
        assert!(spend.amount > 0);
        let exact = transparent::Script::new(&spend.script)
            .pq_multisig_id()
            .is_some();
        multisig += u32::from(exact);

        // The rows named "k-of-n, signers ..": the scriptSig has the size of the multisig spec
        // 3.4 and costs 20k, and all but 6-of-16 are relayed.
        let named = name.split_once(", signers").and_then(|(set, _)| {
            let (k, n) = set.split_once("-of-")?;
            Some((k.parse::<usize>().ok()?, n.parse::<usize>().ok()?))
        });
        if let Some((k, n)) = named {
            assert!(exact, "{name}");
            assert_eq!(spend.result, "OK", "{name}");
            assert_eq!(
                spend.script_sig.len(),
                transparent::pq_multisig::pq_multisig_script_sig_size(k, n),
                "{name}"
            );
            assert_eq!(is_standard_input(&spend.script_sig), k <= 5, "{name}");
            relayed += u32::from(k <= 5);
            let mut coins = vec![output(1, &[]); spend.tx.inputs().len()];
            coins[spend.n_in] = output(spend.amount, &spend.script);
            let tx = with_script_sig(spend.tx.clone(), spend.n_in, &spend.script_sig);
            assert_eq!(
                pq_sig_op_count(&tx, &coins),
                20 * u32::try_from(k).expect("small"),
                "{name}"
            );
        }
        // An extra push is never relayed, whatever the flags of the row.
        if name.starts_with("extra push") {
            assert!(exact && !is_standard_input(&spend.script_sig), "{name}");
        }
        // What the script check accepts under the relay flags is a standard input.
        if exact && spend.result == "OK" && spend.flags.contains(Flags::CleanStack) {
            assert_eq!(
                is_standard_input(&spend.script_sig),
                spend.script_sig.len() <= MAX_STANDARD_PQ_SCRIPTSIG,
                "{name}"
            );
        }

        match decided_before_keys(spend) {
            Some(result) => {
                assert_eq!(result, spend.result, "{name}");
                decided += 1;
                *results.entry(result).or_default() += 1;
            }
            None if exact && !spend.flags.contains(Flags::CleanStack) => {
                // Left to the keys and signatures, or to a push the interpreter refuses.
                assert!(
                    matches!(
                        spend.result.as_str(),
                        "OK" | "PQ_MULTISIG_KEY" | "PQ_MULTISIG_SIG" | "PUSH_SIZE"
                    ),
                    "{name}: {}",
                    spend.result
                );
                by_keys += 1;
            }
            None => {}
        }
    }
    assert_eq!(multisig, 80, "rows that spend an exact multisig output");
    assert_eq!(relayed, 9);
    assert_eq!(decided, 47, "rows decided before any key is hashed");
    assert_eq!(by_keys, 22);
    assert_eq!(
        results.into_iter().collect::<Vec<_>>(),
        [
            ("BAD_OPCODE", 2),
            ("INVALID_STACK_OPERATION", 6),
            ("PQ_CHUNK", 14),
            ("PQ_MULTISIG_HASH", 3),
            ("PQ_MULTISIG_POLICY", 8),
            ("PQ_SCHEME", 1),
            ("SIG_HASHTYPE", 13),
        ]
    );
}

/// PQREADY's height on [`replay_network`]; the rows are verified there, below Vault.
const PQREADY: u32 = 10;

/// A configured testnet with PQREADY at [`PQREADY`], Falcon with it and Vault far above.
fn replay_network() -> Network {
    testnet::Parameters::build()
        .with_activation_heights(ConfiguredActivationHeights {
            before_overwinter: Some(1),
            overwinter: Some(1),
            sapling: Some(1),
            blossom: Some(1),
            heartwood: Some(1),
            canopy: Some(1),
            pqready: Some(PQREADY),
            vault: Some(PQREADY + 1_000),
            ..Default::default()
        })
        .expect("a valid PQREADY schedule")
        .clear_funding_streams()
        .to_network()
        .expect("a valid configured testnet")
}

/// ycash6's name of a script result (`ERROR_NAMES` of its `pq_multisig_tests.cpp`).
fn result_name(result: &Result<(), zakura_script::Error>) -> &'static str {
    let error = match result {
        Ok(()) => return "OK",
        Err(zakura_script::Error::ScriptInvalid) => return "EVAL_FALSE",
        Err(zakura_script::Error::Interpreter { error, .. }) => error,
        Err(_) => return "not a script result",
    };
    match error {
        ScriptError::Opcode(opcode::Error::PushSize(_)) => "PUSH_SIZE",
        ScriptError::CleanStack => "CLEANSTACK",
        ScriptError::Interpreter(_, error) => match error {
            InterpreterError::BadOpcode => "BAD_OPCODE",
            InterpreterError::InvalidStackOperation(_) => "INVALID_STACK_OPERATION",
            InterpreterError::SignatureEncoding(signature::Error::SigHashType(_)) => "SIG_HASHTYPE",
            InterpreterError::PqScheme => "PQ_SCHEME",
            InterpreterError::PqChunk => "PQ_CHUNK",
            InterpreterError::PqSize => "PQ_SIZE",
            InterpreterError::PqCount => "PQ_COUNT",
            InterpreterError::PqMultisigPolicy => "PQ_MULTISIG_POLICY",
            InterpreterError::PqMultisigHash => "PQ_MULTISIG_HASH",
            InterpreterError::PqMultisigKey => "PQ_MULTISIG_KEY",
            InterpreterError::PqMultisigSig => "PQ_MULTISIG_SIG",
            _ => "another interpreter error",
        },
        _ => "another script error",
    }
}

/// ycash6's `ScriptErrorString` of a result name (`src/script/script_error.cpp`).
fn ycash6_text(name: &str) -> &'static str {
    match name {
        "EVAL_FALSE" => {
            "Script evaluated without error but finished with a false/empty top stack element"
        }
        "PUSH_SIZE" => "Push value size limit exceeded",
        "BAD_OPCODE" => "Opcode missing or not understood",
        "INVALID_STACK_OPERATION" => "Operation not valid with the current stack size",
        "SIG_HASHTYPE" => "Signature hash type missing or not understood",
        "PQ_SCHEME" => "OP_CHECKPQSIG scheme unknown or not active",
        "PQ_CHUNK" => "OP_CHECKPQSIG key or signature chunking not canonical",
        "PQ_SIZE" => "OP_CHECKPQSIG key, key hash or signature of the wrong size",
        "PQ_COUNT" => "More than one OP_CHECKPQSIG in a script evaluation",
        "PQ_MULTISIG_POLICY" => "OP_CHECKPQMULTISIG policy malformed",
        "PQ_MULTISIG_HASH" => "OP_CHECKPQMULTISIG policy does not match the output",
        "PQ_MULTISIG_KEY" => "OP_CHECKPQMULTISIG key not in the policy or out of order",
        "PQ_MULTISIG_SIG" => "OP_CHECKPQMULTISIG signature invalid",
        // ycash6 has no text for SCRIPT_ERR_CLEANSTACK.
        "CLEANSTACK" => "unknown error",
        other => panic!("no text for {other}"),
    }
}

/// Verifies the row's input as the node does ([`CachedFfiTransaction::is_valid_in`]), under
/// exactly the row's flags and branch ID.
fn verify(network: &Network, spend: &Spend) -> Result<(), zakura_script::Error> {
    let nu = [NetworkUpgrade::PqReady, NetworkUpgrade::Vault]
        .into_iter()
        .find(|nu| nu.branch_id_on(network).map(u32::from) == Some(spend.branch_id))
        .expect("the row's branch ID is PQREADY's or Vault's");
    let tx = with_script_sig(spend.tx.clone(), spend.n_in, &spend.script_sig);
    // ZIP 243 signs the amount and the script of the verified input only.
    let mut coins = vec![output(1, &[]); tx.inputs().len()];
    coins[spend.n_in] = output(spend.amount, &spend.script);
    // A failure here is no script result, and no row expects one.
    let cached = CachedFfiTransaction::new_on(network, Arc::new(tx), Arc::new(coins), nu)?;

    let mut context = ScriptContext::new(network.clone(), Height(PQREADY), None);
    let consensus = context.flags();
    assert_eq!(
        consensus,
        Flags::P2SH | Flags::CHECKLOCKTIMEVERIFY | Flags::Pq | Flags::PqFalcon
    );
    context.policy_flags = spend.flags - consensus;
    context.cleared_flags = consensus - spend.flags;
    assert_eq!(context.flags(), spend.flags, "{}", spend.name);
    cached.is_valid_in(spend.n_in, &context)
}

/// Asserts the node's verdict for `spend` is ycash6's, by name and by text.
fn assert_ycash6_result(network: &Network, spend: &Spend) {
    let got = verify(network, spend);
    assert_eq!(result_name(&got), spend.result, "{}", spend.name);
    if let Err(error) = &got {
        assert_eq!(
            script_error_string(error),
            ycash6_text(&spend.result),
            "{}",
            spend.name
        );
    }
}

/// The rows whose result never depends on an evaluated `0xc3`: it is not reached, the
/// post-quantum rules are off, or the scriptSig fails first.
const DECIDED_WITHOUT_THE_OPCODE: [&str; 8] = [
    "n is 17, 17 hashes",
    "the single-key spend itself",
    "a multisig signature on the single-key coin",
    "post-quantum rules off",
    "post-quantum rules off, Falcon on",
    "0xc3 not executed",
    "0xc3 not executed, post-quantum rules off",
    "0xc3 twice, post-quantum rules off",
];

/// The harness of [`spend_rows_interpreter_replay`] on the rows that today's interpreter
/// decides: they have ycash6's results. While Falcon multisig is not built, every other row is a
/// bad opcode here: no verdict of a multisig spend has changed.
#[test]
fn spend_rows_decided_without_the_opcode() {
    let _init_guard = zakura_test::init();
    let network = replay_network();
    let spends = spends();
    let mut seen = 0;
    for spend in &spends {
        if DECIDED_WITHOUT_THE_OPCODE.contains(&spend.name.as_str()) {
            assert_ycash6_result(&network, spend);
            seen += 1;
        } else if !PqFeature::Multisig.is_built() {
            let got = verify(&network, spend);
            assert_eq!(result_name(&got), "BAD_OPCODE", "{}", spend.name);
        }
    }
    assert_eq!(seen, DECIDED_WITHOUT_THE_OPCODE.len());
}

/// The one-commit rule ("Switching on" in the module): while `PqFeature::Multisig` is not built
/// no spend that executes `0xc3` verifies. Every row ycash6 accepts by the opcode is a bad
/// opcode here. A common-fork pin whose `eval` evaluates `0xc3`, moved without the switch,
/// fails this test at the first such row.
#[test]
fn no_multisig_spend_verifies_while_not_built() {
    let _init_guard = zakura_test::init();
    if PqFeature::Multisig.is_built() {
        return;
    }
    let network = replay_network();
    let mut accepted_by_the_opcode = 0;
    for spend in &spends() {
        if spend.result != "OK" || DECIDED_WITHOUT_THE_OPCODE.contains(&spend.name.as_str()) {
            continue;
        }
        let got = verify(&network, spend);
        assert!(
            got.is_err(),
            "{}: OP_CHECKPQMULTISIG verifies while PqFeature::Multisig is not built. The \
             common-fork pin and the switch move in one commit",
            spend.name
        );
        assert_eq!(result_name(&got), "BAD_OPCODE", "{}", spend.name);
        accepted_by_the_opcode += 1;
    }
    assert_eq!(
        accepted_by_the_opcode, 16,
        "19 accepted rows, 3 without the opcode"
    );
}

/// Every spend row through the script verifier: ycash6's result, by name and by text.
#[test]
#[ignore = "needs OP_CHECKPQMULTISIG in the forked interpreter: zakura-common-ycash \
            crates/zcash_script/src/pq_multisig.rs `eval` is a stub at the pinned 8da60c95 \
            (beta7 MS-4, then the pin of IN-10). Remove this in the one commit that moves the \
            pin and sets PqFeature::Multisig: \"Switching on\" in pq_multisig_standard.rs"]
fn spend_rows_interpreter_replay() {
    let _init_guard = zakura_test::init();
    let network = replay_network();
    let spends = spends();
    for spend in &spends {
        assert_ycash6_result(&network, spend);
    }
    let accepted = spends.iter().filter(|spend| spend.result == "OK").count();
    assert_eq!((accepted, spends.len() - accepted), (19, 85));
}

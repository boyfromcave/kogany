// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! Ycash (kogany): the relay policy of Falcon multisig. Never consensus.
//!
//! The authority for the input rule, dust, the sigops and the output kind is the multisig spec
//! 3.6 (`docs/plans/yellowback-pq-multisig-spec.md` of the workspace repository), with the rows
//! of `testdata/yellowback/pq_multisig_static.json`. Only the form test has ycash6 code on
//! `upgrade/pqready` to equal (`HasPQMultisigInput`, `src/policy/pqmultisigpolicy.cpp`, and
//! `AnyInputOpcode`, `src/policy/pqfeatures.cpp`). ycash6's twin package (`b7/ms-policy`, not
//! on `upgrade/pqready` yet) has the other four, and this module answers as it does with its
//! forms switch set: `IsStandardPQMultisigInput` on the stack of `EvalScript`
//! (`AreInputsStandard`, `src/policy/policy.cpp`), `PQMultisigDustInputSize`,
//! `PQMultisigOpcodeSigOps` and `PQMultisigInputSigOps` (`src/policy/pqmultisigpolicy.cpp`).
//! The differences that remain are items 5, 8 and 9 of "Switching on" and the note at
//! [`is_standard_input`].
//!
//! - [`has_pq_multisig_input`]: the form test of the first-use refusal `pq-multisig-not-yet`;
//! - [`is_standard_input`]: the scriptSig of an input that spends a multisig output;
//! - [`dust_threshold`]: every multisig output is priced as the largest standard spend;
//! - [`pq_sig_op_count`]: the policy sigops, with `0xc3`.
//!
//! Nothing calls this module yet. [`super::ycash_standard`] keeps its own rules until Falcon
//! multisig is switched on (`PqFeature::Multisig`).
//!
//! # Switching on
//!
//! For the packages that fill the opcode in the common fork (MS-4), move kogany's pin to it
//! (IN-10) and call this module. Nothing here is done yet.
//!
//! **One commit.** The fork has no flag for `0xc3`: under `Flags::Pq` the opcode is alive as
//! soon as the pinned `zcash_script::pq_multisig::eval` evaluates it. So the commit that moves
//! the pin to such a revision is the commit that makes `PqFeature::Multisig.is_built()` true.
//! A pin moved alone lets blocks accept multisig spends while [`has_pq_multisig_input`] still
//! answers false and no relay rule of this module is called.
//! `no_multisig_spend_verifies_while_not_built` (the tests of this module) fails on it.
//!
//! In the fork (ycash6 `EvalScript`'s `OP_CHECKPQMULTISIG` case and `EvalPQMultisig`):
//!
//! 1. `eval` first raises the shared counter `state.pq_sig_count`, as `OP_CHECKPQSIG` does,
//!    and fails with `PqCount` above one; then steps 2 to 11 of the multisig spec 3.3. The
//!    dispatch and the four multisig errors are there already.
//! 2. `pq_multisig::SIGOP_COST` is 0 and feeds `zcash_script::vault::pq_sig_op_count`. It
//!    becomes 320, or that function stays a second count that differs from
//!    [`pq_sig_op_count_script`].
//! 3. The fork's own tests pin the stub (its `vault/tests.rs`) and change with it.
//!
//! In kogany, in the one commit:
//!
//! 4. the pin, `PqFeature::Multisig => true`, and the `#[ignore]` of
//!    `spend_rows_interpreter_replay` removed: all 104 rows then run through the verifier;
//! 5. the caller of [`has_pq_multisig_input`] passes a coin for every input. ycash6 passes an
//!    empty `CTxOut` for a coin it does not have and still reads that input's scriptSig; here
//!    an input without its coin is skipped;
//! 6. [`super::ycash_standard`] counts a P2SH redeem script against its 15-sigop limit with its
//!    own `pq_sig_op_count_script`, which gives `0xc3` nothing. It takes
//!    [`pq_sig_op_count_script`] of this module. (Its opcode walk, `is_pay_to_script_hash`
//!    and `last_push_if_push_only` are shared with this module already.);
//! 7. the twin ycash6 package is replayed against the same `sigops`, `dust` and
//!    `policies.standard` rows before the switch is set, and the comments of this module and
//!    of `zakura_chain::transparent::pq_multisig` cite its functions as merged;
//! 8. a member of a shared signature group. ycash6's twin package skips an input whose role
//!    is `PQShareRole::MEMBER` (`PQSharedPolicyRoles`) in `AreInputsStandard` and in
//!    `GetPQSigOpCount(tx, view)`: its leader's scriptSig is checked and counted. This module
//!    knows no roles: [`pq_sig_op_count`] counts every input, and the caller of
//!    [`is_standard_input`] chooses the inputs. Whoever calls this module skips the members
//!    as ycash6 does, once shared signatures have roles;
//! 9. display and addresses, which this module and `zakura-chain` do not have:
//!    - the output kind: `solver` of [`super::ycash_standard`] has no multisig kind, so the
//!      output is non-standard to it. ycash6: `TX_PQMULTISIG`, shown as `pqmultisig`, with
//!      [`dust_threshold`] and [`is_standard_input`] called for it;
//!    - the address: Base58Check of `version:3 || policyHash:32`, the texts `sqk`, `tqk`
//!      and `rqk` (ycash6 `src/key_io.cpp`). `transparent::Address` refuses them today;
//!      only test code decodes them;
//!    - the opcode's name: `zakura-rpc` `methods/types/ycash_script.rs` writes `0xc3` as
//!      `OP_UNKNOWN` in a script's asm; ycash6 writes `OP_CHECKPQMULTISIG`
//!      (`src/script/script.cpp`) on `upgrade/pqready` already.

use zakura_chain::{
    parameters::PqFeature,
    transaction::Transaction,
    transparent::{
        self,
        pq_multisig::{
            pq_multisig_spend_input_size, pq_multisig_spend_pushes, PqMultisigPolicy,
            PqMultisigSpend, MAX_PQ_MULTISIG_KEYS, MAX_STANDARD_PQ_MULTISIG_K, OP_CHECKPQMULTISIG,
        },
    },
};

use super::ycash_standard::{
    fee_at_rate, get_op, is_pay_to_script_hash, last_push_if_push_only, push_only_stack,
    MAX_STANDARD_PQ_SCRIPTSIG, ONE_THIRD_DUST_THRESHOLD_RATE, OP_CHECKPQSIG,
};

/// The policy sigops of one `OP_CHECKPQMULTISIG` whose policy is not known: as many
/// verifications as a policy has keys at most, `20 x 16`.
// MAX_PQ_MULTISIG_KEYS is 16: the cast cannot truncate.
pub const PQ_MULTISIG_SIGOP_COST: u32 = kogany_pq::SIGOP_COST * MAX_PQ_MULTISIG_KEYS as u32;

/// The serialized size of a multisig output: the value, the script's length byte and its 35
/// bytes.
const OUTPUT_SIZE: usize = 8 + 1 + 35;

/// The scripts an input runs: its scriptSig and, where the coin is known, the spent script.
fn input_scripts<'a>(
    tx: &'a Transaction,
    spent_outputs: &'a [transparent::Output],
) -> impl Iterator<Item = (&'a [u8], Option<&'a [u8]>)> {
    tx.inputs()
        .iter()
        .enumerate()
        .filter_map(|(i, input)| match input {
            transparent::Input::PrevOut { unlock_script, .. } => Some((
                unlock_script.as_raw_bytes(),
                spent_outputs
                    .get(i)
                    .map(|spent| spent.lock_script.as_raw_bytes()),
            )),
            transparent::Input::Coinbase { .. } => None,
        })
}

// ---- the first-use form test ----------------------------------------------------------------

/// Whether `script` holds the opcode `0xc3`, executed or not, and if not the data of its last
/// opcode (ycash6 `AnyOpcode`, `src/policy/pqfeatures.cpp`). A script that does not parse holds it if the byte `0xc2` or
/// `0xc3` occurs from the failing opcode on.
fn holds_multisig_opcode(script: &[u8]) -> (bool, &[u8]) {
    let mut last: &[u8] = &[];
    let mut pos = 0;
    while pos < script.len() {
        let Some((op, data, next)) = get_op(script, pos) else {
            let rest = script.get(pos..).unwrap_or_default();
            return (
                rest.iter()
                    .any(|byte| matches!(*byte, OP_CHECKPQSIG | OP_CHECKPQMULTISIG)),
                &[],
            );
        };
        if op == OP_CHECKPQMULTISIG {
            return (true, &[]);
        }
        last = data;
        pos = next;
    }
    (false, last)
}

/// An input of `tx` runs a script that holds `OP_CHECKPQMULTISIG`, executed or not: its
/// scriptSig, the spent script or, for a P2SH coin, the redeem script (ycash6
/// `HasPQMultisigInput`). Asks no height. False while Falcon multisig is not built.
/// `spent_outputs` has the coin of each input, in input order; an input without its coin is not
/// looked at (see "Switching on", 5). Nor is a coinbase input: ycash6 `AnyInputOpcode` would
/// read its `vin[0].scriptSig`, but neither line passes a coinbase to this test (the mempool
/// refuses one before it, and a block template has none to ask about).
pub fn has_pq_multisig_input(tx: &Transaction, spent_outputs: &[transparent::Output]) -> bool {
    has_pq_multisig_input_if(tx, spent_outputs, PqFeature::is_built)
}

/// [`has_pq_multisig_input`] with `built` in place of [`PqFeature::is_built`], for tests.
pub fn has_pq_multisig_input_if(
    tx: &Transaction,
    spent_outputs: &[transparent::Output],
    built: fn(PqFeature) -> bool,
) -> bool {
    if !built(PqFeature::Multisig) {
        return false;
    }
    input_scripts(tx, spent_outputs).any(|(script_sig, prev)| {
        let Some(prev) = prev else {
            return false;
        };
        let (in_script_sig, redeem) = holds_multisig_opcode(script_sig);
        in_script_sig
            || holds_multisig_opcode(prev).0
            || (is_pay_to_script_hash(prev) && holds_multisig_opcode(redeem).0)
    })
}

// ---- the input ------------------------------------------------------------------------------

/// Whether `script_sig` is a standard spend of a multisig output (multisig spec 3.6; ycash6
/// `AreInputsStandard` for a `TX_PQMULTISIG` coin): at most [`MAX_STANDARD_PQ_SCRIPTSIG`] bytes,
/// a stack that `EvalScript` builds from pushes alone ([`push_only_stack`]: no push above 520
/// bytes, no `OP_RESERVED`), its last item a well-formed policy, and exactly `4k + 1` items.
/// Otherwise the input is `bad-txns-nonstandard-inputs`.
///
/// One answer differs from ycash6's branch read alone: a scriptSig with an opcode that is no
/// push (an `OP_NOP` after a whole spend) is refused here, and `EvalScript` there would run it.
/// No transaction's verdict differs: `IsStandardTx` refuses such a scriptSig first
/// (`scriptsig-not-pushonly`), and so does [`super::ycash_standard::standard_script_sigs`].
pub fn is_standard_input(script_sig: &[u8]) -> bool {
    script_sig.len() <= MAX_STANDARD_PQ_SCRIPTSIG
        && push_only_stack(script_sig).is_some_and(|stack| {
            stack
                .last()
                .and_then(|policy| PqMultisigPolicy::parse(policy))
                .is_some_and(|policy| stack.len() == pq_multisig_spend_pushes(policy.k))
        })
}

// ---- dust -----------------------------------------------------------------------------------

/// The dust limit of every multisig output at `rate_per_k` zatoshi per 1,000 bytes: 3 x the fee
/// of the output and of the largest standard spend, 5-of-16. The output shows a hash, not `k`
/// and `n`, so each one is priced as the largest.
pub fn dust_threshold_at(rate_per_k: u64) -> u64 {
    let spend = pq_multisig_spend_input_size(MAX_STANDARD_PQ_MULTISIG_K, MAX_PQ_MULTISIG_KEYS);
    fee_at_rate(rate_per_k, OUTPUT_SIZE.saturating_add(spend)).saturating_mul(3)
}

/// The dust limit of `output` if it is a multisig output ([`dust_threshold_at`]
/// [`ONE_THIRD_DUST_THRESHOLD_RATE`], multisig spec 3.6), else `None`.
pub fn dust_threshold(output: &transparent::Output) -> Option<u64> {
    output
        .lock_script
        .pq_multisig_id()
        .map(|_| dust_threshold_at(ONE_THIRD_DUST_THRESHOLD_RATE))
}

// ---- sigops ---------------------------------------------------------------------------------

/// The policy sigops of one script (multisig spec 3.6; ycash6 `GetPQSigOpCount(script)` counts
/// `0xc2` alone on `upgrade/pqready`, and both in its twin package): [`kogany_pq::SIGOP_COST`] for each `OP_CHECKPQSIG` opcode
/// and [`PQ_MULTISIG_SIGOP_COST`] for each `OP_CHECKPQMULTISIG`, executed or not and not inside
/// a push, up to the first opcode that does not parse.
pub fn pq_sig_op_count_script(script: &[u8]) -> u32 {
    let mut n: u32 = 0;
    let mut pos = 0;
    while let Some((op, _, next)) = get_op(script, pos) {
        n = n.saturating_add(match op {
            OP_CHECKPQSIG => kogany_pq::SIGOP_COST,
            OP_CHECKPQMULTISIG => PQ_MULTISIG_SIGOP_COST,
            _ => 0,
        });
        pos = next;
    }
    n
}

/// The policy sigops of the script an input spends, given its scriptSig.
///
/// A multisig output whose scriptSig has only pushes, the last one a well-formed policy, costs
/// `20k`: that replaces the flat cost of its `0xc3`, it is not added to it. The size and the
/// number of the pushes are not asked (ycash6 `PQMultisigInputSigOps`). Any other script
/// costs [`pq_sig_op_count_script`], and a P2SH coin also that of its redeem script.
fn spent_script_sig_op_count(script_sig: &[u8], prev: &[u8]) -> u32 {
    let flat = pq_sig_op_count_script(prev);
    if transparent::Script::new(prev).pq_multisig_id().is_some() {
        return PqMultisigSpend::parse(script_sig).map_or(flat, |spend| {
            kogany_pq::SIGOP_COST.saturating_mul(u32::from(spend.policy.k))
        });
    }
    if is_pay_to_script_hash(prev) {
        if let Some(redeem) = last_push_if_push_only(script_sig) {
            return flat.saturating_add(pq_sig_op_count_script(redeem));
        }
    }
    flat
}

/// The policy sigops of a transaction (multisig spec 3.6): ycash6 `GetPQSigOpCount(tx, view)`
/// with the multisig rule the specification adds. For each input the count of its
/// scriptSig, and of the script it spends ([`pq_sig_op_count_script`], or `20k` for a multisig
/// output whose scriptSig names its policy). `spent_outputs` is in input order; an input without
/// its spent output counts its scriptSig only, and a coinbase input counts nothing. Equal to
/// [`super::ycash_standard::pq_sig_op_count`] where no script holds `0xc3`.
pub fn pq_sig_op_count(tx: &Transaction, spent_outputs: &[transparent::Output]) -> u32 {
    input_scripts(tx, spent_outputs).fold(0u32, |n, (script_sig, prev)| {
        n.saturating_add(pq_sig_op_count_script(script_sig))
            .saturating_add(prev.map_or(0, |prev| spent_script_sig_op_count(script_sig, prev)))
    })
}

#[cfg(test)]
mod tests;

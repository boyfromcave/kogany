// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! Ycash (kogany): the relay policy of Falcon multisig. Never consensus.
//!
//! The authority for the input rule, dust, the sigops and the output kind is the multisig spec
//! 3.6 (`docs/plans/yellowback-pq-multisig-spec.md` of the workspace repository), with the rows
//! of `testdata/yellowback/pq_multisig_static.json`. This module answers as ycash6
//! `upgrade/pqready` does with its forms switch set (`-pqmultisigforms`, beta7 MS-3, #266):
//! `HasPQMultisigInput` (`src/policy/pqmultisigpolicy.cpp`, with `AnyInputOpcode`,
//! `src/policy/pqfeatures.cpp`), `IsStandardPQMultisigInput` on the stack of `EvalScript`
//! (`AreInputsStandard`, `src/policy/policy.cpp`), `PQMultisigDustInputSize`,
//! `PQMultisigOpcodeSigOps` and `PQMultisigInputSigOps`. The differences that remain are listed
//! under "The switch" and at [`is_standard_input`].
//!
//! - [`has_pq_multisig_input`]: the form test of the first-use refusal `pq-multisig-not-yet`;
//! - [`is_standard_input`]: the scriptSig of an input that spends a multisig output;
//! - [`dust_threshold`]: every multisig output is priced as the largest standard spend;
//! - [`pq_sig_op_count`]: the policy sigops, with `0xc3`.
//!
//! [`super::ycash_standard`] calls this module while the forms of Falcon multisig are built
//! (`PqFeature::multisig_forms_built`, ycash6 `PQMultisigFormsBuilt`): its `solver` gives the
//! kind `pqmultisig`, `is_standard_tx` refuses the output below the first-use height and prices
//! its dust here, `are_inputs_standard` asks [`is_standard_input`], and its sigop count is
//! [`pq_sig_op_count_script`] and [`spent_script_sig_op_count`]. ycash6 `upgrade/pqready` has
//! its forms switch off, and so does this build: a multisig output is then an unknown script to
//! relay. [`has_pq_multisig_input`] asks `PqFeature::Multisig` alone, as ycash6
//! `HasPQMultisigInput` asks `PQMultisigBuilt`.
//!
//! # The switches
//!
//! **One commit.** The fork has no flag for `0xc3`: under `Flags::Pq` the opcode is alive as
//! soon as the pinned `zcash_script::pq_multisig::eval` evaluates it (zakura-common-ycash, beta7
//! MS-4). So the commit that moved the pin to that revision is the one that made
//! `PqFeature::Multisig.is_built()` true, and `spend_rows_interpreter_replay` (the tests of this
//! module) runs all 104 rows through the verifier.
//!
//! **The forms** are a second switch, set together with ycash6's. What this build still lacks
//! for them, beside the relay rules here (beta7 IN-7b and IN-11):
//!
//! - an input without its coin: ycash6 passes an empty `CTxOut` for a coin it does not have and
//!   still reads that input's scriptSig; here such an input is skipped. The mempool passes a coin
//!   for every input, so no verdict differs;
//! - display, addresses and indexes: `transparent::Address` has no `sqk`, `tqk` or `rqk` form,
//!   the address index and the value pools see the output as an ordinary transparent one, and
//!   `validateaddress` does not decode it.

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
pub(super) fn spent_script_sig_op_count(script_sig: &[u8], prev: &[u8]) -> u32 {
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

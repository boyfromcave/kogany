// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! Ycash (kogany): relay policy of `OP_CHECKPQMULTISIG` (ycash6
//! `src/policy/pqmultisigpolicy.{h,cpp}`).

use zakura_chain::{parameters::PqFeature, transaction::Transaction, transparent};

use super::ycash_standard::any_input_opcode;

/// `OP_CHECKPQMULTISIG`.
pub const OP_CHECKPQMULTISIG: u8 = 0xc3;

/// An input of `tx` runs a script that holds `OP_CHECKPQMULTISIG`, executed or not (ycash6
/// `HasPQMultisigInput`). No height is asked. `false` while the feature is not built. `spent`
/// has the coin of each input, in input order.
pub fn has_pq_multisig_input(tx: &Transaction, spent: &[transparent::Output]) -> bool {
    has_pq_multisig_input_if(tx, spent, PqFeature::is_built)
}

/// [`has_pq_multisig_input`] with `built` in place of [`PqFeature::is_built`], for tests.
pub(crate) fn has_pq_multisig_input_if(
    tx: &Transaction,
    spent: &[transparent::Output],
    built: fn(PqFeature) -> bool,
) -> bool {
    built(PqFeature::Multisig) && any_input_opcode(tx, spent, |op, _| op == OP_CHECKPQMULTISIG)
}

// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! Ycash (kogany): the coinbase-eligible post-quantum scripts (pqready plan PQ-D4..PQ-D6, R-4).
//!
//! The PQ coinbase rule asks one predicate, [`Script::is_pq_coinbase_eligible`]: "is this script
//! one of the coinbase-eligible shapes, with a registered signature scheme". It is asked in two
//! places:
//!
//! - step 1 (spend side): a coinbase output paying such a script is exempt from the
//!   forced-shielding rule (`zakura_state::check::transparent_coinbase_spend`);
//! - step 2 (creation side): every coinbase output with a non-zero value must pay such a script
//!   (`zakura_consensus::transaction::check::pq_coinbase_outputs`).
//!
//! The list of shapes is explicit and short ([`eligible_scheme`]). It has one entry, the
//! post-quantum pay-to-key-hash script TX_PQPKH. A new shape joins it only in the upgrade that
//! introduces the shape (PQ-D6). The scheme is not a list here: the shape decodes the scheme
//! number and the scheme registry answers (`kogany_vault::template::is_known_pq_scheme`, ycash6
//! `pq::IsKnownScheme`), so a newly registered scheme qualifies with no change to this rule.
//! Whether the scheme is *active* (FN-DSA-512 behind the Falcon height) is not asked by that
//! predicate. A second one asks it, [`Network::is_pq_coinbase_scheme_inactive`]: from step 1 a
//! coinbase output with a non-zero value may not pay a coinbase-eligible script whose scheme
//! no spend at the block's height could verify (reject reason `bad-cb-pq-scheme-inactive`),
//! because nothing could spend the coin until the scheme is admitted, and on a network that
//! never admits it, ever.

use super::Script;
use crate::{block::Height, parameters::Network};

/// `OP_1`, the small-integer opcode of scheme number 1; `OP_16` is `OP_1 + 15`.
const OP_1: u8 = 0x51;
/// `OP_16`, the last small-integer opcode.
const OP_16: u8 = 0x60;
/// `OP_CHECKPQSIG` (quantum plan section 4.2).
const OP_CHECKPQSIG: u8 = 0xc2;

/// The scheme number of `script` if it is a coinbase-eligible shape whose scheme `registry`
/// knows, else `None`.
///
/// The shapes, in full:
///
/// 1. TX_PQPKH (quantum spec section 2.1): exactly the 35 bytes
///    `0x20 <keyHash:32> OP_<scheme> OP_CHECKPQSIG`, the scheme pushed as one small-integer
///    opcode (`OP_1`..`OP_16`).
///
/// `registry` is a parameter so a test can register a scheme the node does not have yet.
pub fn eligible_scheme(script: &[u8], registry: impl Fn(u8) -> bool) -> Option<u8> {
    let [0x20, key_hash @ .., scheme_op @ OP_1..=OP_16, OP_CHECKPQSIG] = script else {
        return None;
    };
    if key_hash.len() != 32 {
        return None;
    }
    let scheme = scheme_op - (OP_1 - 1);
    registry(scheme).then_some(scheme)
}

/// The node's scheme registry: `kogany_vault`'s in a `ycash` build, empty in a Zcash build.
fn is_registered_scheme(scheme: u8) -> bool {
    #[cfg(feature = "ycash")]
    return kogany_vault::template::is_known_pq_scheme(scheme);
    #[cfg(not(feature = "ycash"))]
    {
        let _ = scheme;
        false
    }
}

impl Script {
    /// Is this a coinbase-eligible post-quantum script: one of the eligible shapes
    /// ([`eligible_scheme`]) with a scheme the registry knows? Always `false` in a Zcash build.
    pub fn is_pq_coinbase_eligible(&self) -> bool {
        eligible_scheme(self.as_raw_bytes(), is_registered_scheme).is_some()
    }
}

impl Network {
    /// Is `script` a coinbase-eligible post-quantum script ([`Script::is_pq_coinbase_eligible`])
    /// whose signature scheme is not active at `height` on this network (ycashd
    /// `IsPQCoinbaseSchemeInactive`, `ycash6 src/main.cpp`)? `false` for any other script.
    ///
    /// The activity of a scheme is the script flags' at that height (`zakura_script`'s
    /// `script_flags`, ycashd `GetVaultScriptFlags`): scheme 0x01 (SLH-DSA-SHA2-128s) from the
    /// PQREADY upgrade, scheme 0x02 (FN-DSA-512) from the Falcon height with PQREADY active
    /// ([`Network::pq_falcon_height`]). A scheme registered later counts as inactive until this
    /// function names its height.
    ///
    /// # Consensus
    ///
    /// From PQ coinbase step 1 a coinbase output with a non-zero value must not pay such a
    /// script (`zakura_consensus::transaction::check::pq_coinbase_outputs`).
    pub fn is_pq_coinbase_scheme_inactive(&self, height: Height, script: &Script) -> bool {
        let Some(scheme) = eligible_scheme(script.as_raw_bytes(), is_registered_scheme) else {
            return false;
        };
        match scheme {
            // SLH-DSA-SHA2-128s (`kogany_vault::template::PQ_SCHEME_SLH_DSA_SHA2_128S`).
            1 => !self.is_pqready_active(height),
            // FN-DSA-512 (`PQ_SCHEME_FN_DSA_512`), ycashd `IsPQFalconActive`.
            2 => {
                !(self.is_pqready_active(height)
                    && self
                        .pq_falcon_height()
                        .is_some_and(|falcon| height >= falcon))
            }
            _ => true,
        }
    }
}

#[cfg(test)]
mod tests;

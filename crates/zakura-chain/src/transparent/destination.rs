// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! Ycash (kogany): the destination of a transparent output script, as ycash6's
//! `ExtractDestination` (`src/script/standard.cpp`) names it, including the post-quantum
//! TX_PQPKH `0x20 <keyHash:32> OP_1|OP_2 OP_CHECKPQSIG` (quantum spec §2.1), whose destination
//! is a [`PqKeyId`] (`CPQKeyID`), and the Falcon multisig TX_PQMULTISIG, whose destination is a
//! [`PqMultisigId`] (`CPQMultisigID`). The TX_PQPKH shape is matched here
//! ([`super::pq_multisig::match_pq_key_hash_if`]), not through kogany-yellowback's holder rule,
//! because scheme 3 (Bonsai) is a key here where it is built but never a YED holder.

use super::pq_multisig::{match_pq_key_hash_if, pq_forms_built, PqMultisigId};
use super::{Output, Script};
use crate::parameters::PqFeature;

/// A post-quantum key id, the TX_PQPKH destination (ycash6 `CPQKeyID`): the scheme byte and
/// `keyHash = SHA256(scheme || pk)`.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct PqKeyId {
    /// The scheme byte (1 = SLH-DSA-SHA2-128s, 2 = FN-DSA-512, 3 = Bonsai where built).
    pub scheme: u8,
    /// `SHA256(scheme || pk)`.
    pub key_hash: [u8; 32],
}

/// What a transparent output script pays to (ycash6 `CTxDestination` from `ExtractDestination`).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Destination {
    /// A P2PKH's key hash, or the Hash160 of a valid P2PK key (`CKeyID`).
    PubKeyHash([u8; 20]),
    /// A P2SH's script hash (`CScriptID`).
    ScriptHash([u8; 20]),
    /// A TX_PQPKH's key id (`CPQKeyID`).
    PqKeyHash(PqKeyId),
    /// A TX_PQMULTISIG's policy id (`CPQMultisigID`), only where multisig is built.
    PqMultisig(PqMultisigId),
}

/// `CPubKey::ValidSize` for a push: the length its header byte implies.
fn valid_pubkey_size(key: &[u8]) -> bool {
    match key.first() {
        Some(2 | 3) => key.len() == 33,
        Some(4 | 6 | 7) => key.len() == 65,
        _ => false,
    }
}

impl Script {
    /// The TX_PQPKH key id (ycash6 `MatchPayToPQKeyHash`): exactly the 35-byte
    /// `0x20 <keyHash:32> OP_n OP_CHECKPQSIG` with a registered scheme, or scheme 3 where Bonsai
    /// is built ([`pq_forms_built`]), else `None`.
    pub fn pq_key_id(&self) -> Option<PqKeyId> {
        self.pq_key_id_if(pq_forms_built())
    }

    /// [`Script::pq_key_id`] with `built` in place of [`PqFeature::is_built`].
    pub fn pq_key_id_if(&self, built: fn(PqFeature) -> bool) -> Option<PqKeyId> {
        match_pq_key_hash_if(self.as_raw_bytes(), built)
    }

    /// The TX_PQPKH key id as ycash6 `Solver` reads it for relay (its `MatchPayToPQKeyHash`):
    /// [`Script::pq_key_id`], and also the scheme `OP_3` (Bonsai) while Bonsai is built. Only
    /// the relay rules ask this. The address index, the value pools and the RPC display still
    /// read [`Script::pq_key_id`], so they treat a Bonsai output as beta6 did.
    pub fn pq_plain_key_id(&self) -> Option<PqKeyId> {
        self.pq_plain_key_id_if(crate::parameters::PqFeature::is_built)
    }

    /// [`Script::pq_plain_key_id`] with `built` in place of
    /// [`PqFeature::is_built`](crate::parameters::PqFeature::is_built), for tests.
    pub fn pq_plain_key_id_if(
        &self,
        built: fn(crate::parameters::PqFeature) -> bool,
    ) -> Option<PqKeyId> {
        if let Some(id) = self.pq_key_id() {
            return Some(id);
        }
        match self.as_raw_bytes() {
            [0x20, hash @ .., 0x53, 0xc2] if built(crate::parameters::PqFeature::Bonsai) => {
                Some(PqKeyId {
                    scheme: 0x03,
                    key_hash: <[u8; 32]>::try_from(hash).ok()?,
                })
            }
            _ => None,
        }
    }

    /// The destination (ycash6 `ExtractDestination`): P2SH, P2PKH, a P2PK with a valid-size key
    /// (as its Hash160), TX_PQPKH and TX_PQMULTISIG; `None` for every other script, multisig and OP_RETURN
    /// included.
    pub fn destination(&self) -> Option<Destination> {
        let s = self.as_raw_bytes();
        if let [0xa9, 20, hash @ .., 0x87] = s {
            return <[u8; 20]>::try_from(hash).ok().map(Destination::ScriptHash);
        }
        if let [0x76, 0xa9, 20, hash @ .., 0x88, 0xac] = s {
            return <[u8; 20]>::try_from(hash).ok().map(Destination::PubKeyHash);
        }
        if let [n @ (33 | 65), key @ .., 0xac] = s {
            if key.len() == usize::from(*n) && valid_pubkey_size(key) {
                return Some(Destination::PubKeyHash(kogany_vault::template::hash160(
                    key,
                )));
            }
        }
        self.pq_key_id()
            .map(Destination::PqKeyHash)
            .or_else(|| self.pq_multisig_id_if_built().map(Destination::PqMultisig))
    }
}

impl Output {
    /// The destination of this output's lock script ([`Script::destination`]).
    pub fn destination(&self) -> Option<Destination> {
        self.lock_script.destination()
    }
}

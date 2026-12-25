// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! Ycash (kogany): the message of a shared post-quantum signature (ycash6
//! `src/script/pqshared.cpp`, `PQSharedDigest`).
//!
//! This is the message only. Which input is a leader, and of which script, is decided by
//! `zakura_script::pq_share_roles`.

use std::sync::OnceLock;

use blake2b_simd::State;

use super::{
    v4::{
        hasher, joinsplits_hash, outputs_hash, prevouts_hash, sapling_outputs_hash,
        sapling_spends_hash, sequence_hash, update_serialized,
    },
    SigHash,
};
use crate::{parameters::ConsensusBranchId, transaction::Transaction, transparent};

const SHARED_PERSONALIZATION_PREFIX: &[u8; 12] = b"YcashPQShare";
const SPENT_COINS_PERSONALIZATION: &[u8; 16] = b"YcashPQSpentCoin";
/// As in the ordinary message of a Yugen transaction (ycash6 `SignatureHash`).
const YUGEN_TX_PERSONALIZATION: &[u8; 16] = b"ZcashYugenTxHash";

const OVERWINTERED_FLAG: u32 = 1 << 31;
const V4_VERSION: u32 = 4;

/// The hash type field of the message: `SIGHASH_PQ_SHARED`.
const SHARED_HASH_TYPE: u32 = 0x11;

/// The length of a group's script: `0x20 <keyHash:32> OP_n OP_CHECKPQSIG`.
const GROUP_SCRIPT_LEN: u8 = 35;

/// What the shared message of one transaction needs, under one branch id.
#[derive(Debug)]
pub(super) struct PqSharedSighash {
    branch_id: u32,
    transaction: Transaction,
    spent: Vec<transparent::Output>,
    /// The message up to its group script, made at first use.
    fields: OnceLock<State>,
}

impl PqSharedSighash {
    /// `None` if `transaction` can have no group: not v4, a coinbase, a coin missing, or no
    /// empty scriptSig. `all_previous_outputs` has the coin of each input, in input order. Must
    /// not hash: it runs where the script cache is built.
    pub(super) fn new(
        transaction: &Transaction,
        branch_id: ConsensusBranchId,
        all_previous_outputs: &[transparent::Output],
    ) -> Option<Self> {
        let Transaction::V4 { inputs, .. } = transaction else {
            return None;
        };
        let mut any_empty = false;
        for input in inputs {
            match input {
                transparent::Input::PrevOut { unlock_script, .. } => {
                    any_empty |= unlock_script.as_raw_bytes().is_empty();
                }
                transparent::Input::Coinbase { .. } => return None,
            }
        }
        if !any_empty || all_previous_outputs.len() != inputs.len() {
            return None;
        }
        Some(Self {
            branch_id: u32::from(branch_id),
            transaction: transaction.clone(),
            spent: all_previous_outputs.to_vec(),
            fields: OnceLock::new(),
        })
    }

    /// The message the leader of the group of `group_script` signs, `None` if `group_script`
    /// does not have the length of a group's script.
    pub(super) fn digest(&self, group_script: &[u8]) -> Option<SigHash> {
        if group_script.len() != usize::from(GROUP_SCRIPT_LEN) {
            return None;
        }
        let mut state = self.fields.get_or_init(|| self.fields()).clone();
        state.update(&[GROUP_SCRIPT_LEN]);
        state.update(group_script);
        Some(SigHash(
            state
                .finalize()
                .as_bytes()
                .try_into()
                .expect("BLAKE2b output length is configured to 32 bytes"),
        ))
    }

    /// Fields 1 to 14 of the message (shared-signatures contract, 2.3).
    fn fields(&self) -> State {
        let Transaction::V4 {
            inputs,
            outputs,
            expiry_height,
            joinsplit_data,
            sapling_shielded_data,
            yugen,
            ..
        } = &self.transaction
        else {
            unreachable!("new() keeps v4 transactions only");
        };
        let zero = [0u8; 32];
        let or_zero = |hash: Option<blake2b_simd::Hash>| -> [u8; 32] {
            hash.map_or(zero, |hash| {
                hash.as_bytes()
                    .try_into()
                    .expect("BLAKE2b output length is configured to 32 bytes")
            })
        };
        let version_group_id = self
            .transaction
            .version_group_id()
            .expect("a v4 transaction has a version group");
        let sapling = sapling_shielded_data.as_deref();

        let mut spent_coins = hasher(SPENT_COINS_PERSONALIZATION);
        for coin in &self.spent {
            update_serialized(&mut spent_coins, coin);
        }

        let mut personalization = [0; 16];
        personalization[..12].copy_from_slice(SHARED_PERSONALIZATION_PREFIX);
        personalization[12..].copy_from_slice(&self.branch_id.to_le_bytes());
        let mut state = hasher(&personalization);

        state.update(&(OVERWINTERED_FLAG | V4_VERSION).to_le_bytes());
        state.update(&version_group_id.to_le_bytes());
        state.update(prevouts_hash(inputs).as_bytes());
        state.update(spent_coins.finalize().as_bytes());
        state.update(sequence_hash(inputs).as_bytes());
        state.update(outputs_hash(outputs).as_bytes());
        state.update(&or_zero(joinsplits_hash(joinsplit_data.as_deref())));
        state.update(&or_zero(sapling.and_then(sapling_spends_hash)));
        state.update(&or_zero(sapling.and_then(sapling_outputs_hash)));
        state.update(&self.transaction.raw_lock_time().to_le_bytes());
        state.update(&expiry_height.0.to_le_bytes());
        state.update(
            &sapling
                .map_or(0, |data| data.value_balance.zatoshis())
                .to_le_bytes(),
        );
        if let Some(yugen) = yugen.as_deref() {
            let mut hash_yugen = hasher(YUGEN_TX_PERSONALIZATION);
            hash_yugen.update(&yugen.transfer);
            state.update(hash_yugen.finalize().as_bytes());
        }
        state.update(&SHARED_HASH_TYPE.to_le_bytes());
        state
    }
}

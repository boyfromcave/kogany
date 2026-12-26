// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! Ycash (kogany): the message of a shared post-quantum signature (ycash6
//! `src/script/pqshared.cpp`, `PQSharedDigest`).
//!
//! This is the message only. Which input is a leader, and of which script, is decided by
//! `zakura_script::pq_share_roles`.

use std::sync::OnceLock;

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
    fields: OnceLock<Vec<u8>>,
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
        let mut personalization = [0; 16];
        personalization[..12].copy_from_slice(SHARED_PERSONALIZATION_PREFIX);
        personalization[12..].copy_from_slice(&self.branch_id.to_le_bytes());
        let mut state = hasher(&personalization);
        state.update(self.fields.get_or_init(|| self.fields()));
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
    fn fields(&self) -> Vec<u8> {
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
        let or_zero = |hash: Option<blake2b_simd::Hash>| -> [u8; 32] {
            hash.map_or([0; 32], |hash| {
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

        let mut fields = Vec::with_capacity(284);
        fields.extend_from_slice(&(OVERWINTERED_FLAG | V4_VERSION).to_le_bytes());
        fields.extend_from_slice(&version_group_id.to_le_bytes());
        fields.extend_from_slice(prevouts_hash(inputs).as_bytes());
        fields.extend_from_slice(spent_coins.finalize().as_bytes());
        fields.extend_from_slice(sequence_hash(inputs).as_bytes());
        fields.extend_from_slice(outputs_hash(outputs).as_bytes());
        fields.extend_from_slice(&or_zero(joinsplits_hash(joinsplit_data.as_deref())));
        fields.extend_from_slice(&or_zero(sapling.and_then(sapling_spends_hash)));
        fields.extend_from_slice(&or_zero(sapling.and_then(sapling_outputs_hash)));
        fields.extend_from_slice(&self.transaction.raw_lock_time().to_le_bytes());
        fields.extend_from_slice(&expiry_height.0.to_le_bytes());
        fields.extend_from_slice(
            &sapling
                .map_or(0, |data| data.value_balance.zatoshis())
                .to_le_bytes(),
        );
        if let Some(yugen) = yugen.as_deref() {
            let mut hash_yugen = hasher(YUGEN_TX_PERSONALIZATION);
            hash_yugen.update(&yugen.transfer);
            fields.extend_from_slice(hash_yugen.finalize().as_bytes());
        }
        fields.extend_from_slice(&SHARED_HASH_TYPE.to_le_bytes());
        fields
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use serde_json::Value;
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::{amount::Amount, block::Height, serialization::ZcashDeserializeInto};

    /// `testdata/yellowback/pq_shared_vectors.json`, after checking it against `PIN`.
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

    fn bytes(vector: &Value, key: &str) -> Vec<u8> {
        hex::decode(vector[key].as_str().expect("a hex string")).expect("hex")
    }

    fn transaction(vector: &Value) -> Transaction {
        bytes(vector, "tx")
            .zcash_deserialize_into()
            .expect("the transaction parses")
    }

    fn spent(vector: &Value) -> Vec<transparent::Output> {
        vector["spent"]
            .as_array()
            .expect("spent")
            .iter()
            .map(|coin| transparent::Output {
                value: Amount::try_from(coin["value"].as_u64().expect("zatoshi")).expect("valid"),
                lock_script: transparent::Script::new(&bytes(coin, "script")),
            })
            .collect()
    }

    fn branch(vector: &Value) -> ConsensusBranchId {
        let id = vector["branchId"].as_str().expect("a branch id");
        ConsensusBranchId(u32::from_str_radix(id, 16).expect("hexadecimal"))
    }

    fn blake(personalization: &[u8; 16], data: &[u8]) -> Vec<u8> {
        let mut state = hasher(personalization);
        state.update(data);
        state.finalize().as_bytes().to_vec()
    }

    fn shared_personalization(branch: ConsensusBranchId) -> [u8; 16] {
        let mut personalization = *b"YcashPQShare\0\0\0\0";
        personalization[12..].copy_from_slice(&u32::from(branch).to_le_bytes());
        personalization
    }

    fn digest_of(
        transaction: &Transaction,
        branch: ConsensusBranchId,
        spent: &[transparent::Output],
        group_script: &[u8],
    ) -> [u8; 32] {
        PqSharedSighash::new(transaction, branch, spent)
            .expect("an empty scriptSig")
            .digest(group_script)
            .expect("a 35-byte script")
            .0
    }

    /// The Yugen vectors need the Yugen version group, which a build without `yugen` may refuse
    /// to parse.
    fn parses(vector: &Value) -> bool {
        bytes(vector, "tx")
            .zcash_deserialize_into::<Transaction>()
            .is_ok()
    }

    /// Every digest vector: the message, its hash, and the hash of the spent coins. The file
    /// agrees with itself, and nothing is hashed before the first digest is asked.
    #[test]
    fn digest_vectors() {
        let _init_guard = zakura_test::init();
        let vectors = vectors();
        let digests = vectors["digests"].as_array().expect("digests");
        assert_eq!(digests.len(), 15);
        let mut checked = 0;
        for vector in digests {
            let name = vector["name"].as_str().expect("a name");
            if !parses(vector) {
                assert!(name.contains("Yugen"), "{name} does not parse");
                continue;
            }
            let (transaction, spent, branch) = (transaction(vector), spent(vector), branch(vector));
            let group_script = bytes(vector, "groupScript");
            let preimage = bytes(vector, "preimage");

            let shared = PqSharedSighash::new(&transaction, branch, &spent).expect(name);
            assert!(shared.fields.get().is_none(), "{name}: hashed too early");
            let digest = shared.digest(&group_script).expect(name);
            assert_eq!(
                hex::encode(digest.0),
                vector["digest"].as_str().expect("hex"),
                "{name}"
            );

            let fields = shared.fields.get().expect("made by the digest");
            assert_eq!(preimage.len(), fields.len() + 36, "{name}");
            assert_eq!(fields[..], preimage[..fields.len()], "{name}");
            assert_eq!(preimage[fields.len()], 35, "{name}");
            assert_eq!(preimage[fields.len() + 1..], group_script[..], "{name}");
            assert_eq!(
                preimage.len(),
                if transaction.is_yugen() { 320 } else { 288 }
            );
            assert_eq!(fields[fields.len() - 4..], [0x11, 0, 0, 0], "{name}");

            assert_eq!(
                fields[40..72],
                bytes(vector, "hashSpentCoins")[..],
                "{name}"
            );
            let mut coins = Vec::new();
            for coin in &spent {
                update_serialized_into(&mut coins, coin);
            }
            assert_eq!(
                fields[40..72],
                blake(b"YcashPQSpentCoin", &coins)[..],
                "{name}"
            );
            assert_eq!(
                blake(&shared_personalization(branch), &preimage)[..],
                digest.0[..],
                "{name}"
            );
            checked += 1;
        }
        // Only the vectors of the Yugen version group may be left out, and only without `yugen`.
        assert!(checked >= 13);
        if cfg!(feature = "yugen") {
            assert_eq!(checked, 15);
        }
    }

    fn update_serialized_into(bytes: &mut Vec<u8>, coin: &transparent::Output) {
        use crate::serialization::ZcashSerialize;
        coin.zcash_serialize(bytes)
            .expect("writing to a vector is infallible");
    }

    fn inputs_of(transaction: &mut Transaction) -> &mut Vec<transparent::Input> {
        match transaction {
            Transaction::V4 { inputs, .. } => inputs,
            _ => panic!("the vectors are v4 transactions"),
        }
    }

    fn set_script_sig(input: &mut transparent::Input, script_sig: &[u8]) {
        match input {
            transparent::Input::PrevOut { unlock_script, .. } => {
                *unlock_script = transparent::Script::new(script_sig);
            }
            transparent::Input::Coinbase { .. } => panic!("no coinbase in the vectors"),
        }
    }

    /// No message where no group can be: no empty scriptSig, a coin too few or too many, a
    /// coinbase input, another transaction version. A script of another length has no message.
    #[test]
    fn no_message_without_an_empty_script_sig_and_every_coin() {
        let _init_guard = zakura_test::init();
        let vectors = vectors();
        let vector = &vectors["digests"][0];
        let (transaction, spent, branch) = (transaction(vector), spent(vector), branch(vector));
        let group_script = bytes(vector, "groupScript");
        let shared = PqSharedSighash::new(&transaction, branch, &spent).expect("a group");
        for len in [0, 1, 34, 36, 300] {
            assert_eq!(shared.digest(&vec![0x20; len]), None, "{len}");
        }
        assert!(shared.digest(&group_script).is_some());

        let mut signed = transaction.clone();
        for input in inputs_of(&mut signed) {
            set_script_sig(input, &[0x51]);
        }
        assert!(PqSharedSighash::new(&signed, branch, &spent).is_none());

        assert!(PqSharedSighash::new(&transaction, branch, &spent[1..]).is_none());
        assert!(PqSharedSighash::new(&transaction, branch, &[]).is_none());
        let mut more = spent.clone();
        more.push(spent[0].clone());
        assert!(PqSharedSighash::new(&transaction, branch, &more).is_none());

        let mut coinbase = transaction.clone();
        inputs_of(&mut coinbase)[0] = transparent::Input::Coinbase {
            height: Height(1),
            data: Vec::new(),
            sequence: 0,
        };
        assert!(PqSharedSighash::new(&coinbase, branch, &spent).is_none());

        let Transaction::V4 {
            inputs,
            outputs,
            lock_time,
            expiry_height,
            ..
        } = transaction
        else {
            panic!("the vectors are v4 transactions");
        };
        let v3 = Transaction::V3 {
            inputs,
            outputs,
            lock_time,
            expiry_height,
            joinsplit_data: None,
        };
        assert!(PqSharedSighash::new(&v3, branch, &spent).is_none());
    }

    /// Each part of the transaction and of the spent coins that the message covers changes it,
    /// and a scriptSig does not.
    #[test]
    fn the_message_covers_every_input_coin_and_output() {
        let _init_guard = zakura_test::init();
        let vectors = vectors();
        let vector = &vectors["digests"][0];
        let (transaction, spent, branch) = (transaction(vector), spent(vector), branch(vector));
        let group_script = bytes(vector, "groupScript");
        let base = digest_of(&transaction, branch, &spent, &group_script);
        let last = spent.len() - 1;
        assert!(last >= 1);

        let changed_tx = |edit: &dyn Fn(&mut Transaction)| {
            let mut transaction = transaction.clone();
            edit(&mut transaction);
            digest_of(&transaction, branch, &spent, &group_script)
        };
        let changed_coins = |edit: &dyn Fn(&mut Vec<transparent::Output>)| {
            let mut spent = spent.clone();
            edit(&mut spent);
            digest_of(&transaction, branch, &spent, &group_script)
        };

        let digests = [
            changed_tx(&|tx| match &mut inputs_of(tx)[last] {
                transparent::Input::PrevOut { outpoint, .. } => outpoint.index ^= 1,
                _ => unreachable!("no coinbase in the vectors"),
            }),
            changed_tx(&|tx| match &mut inputs_of(tx)[last] {
                transparent::Input::PrevOut { sequence, .. } => *sequence ^= 1,
                _ => unreachable!("no coinbase in the vectors"),
            }),
            changed_tx(&|tx| match tx {
                Transaction::V4 { outputs, .. } => {
                    outputs[0].value = Amount::try_from(1).expect("valid");
                }
                _ => unreachable!("v4"),
            }),
            changed_tx(&|tx| match tx {
                Transaction::V4 { outputs, .. } => outputs.clear(),
                _ => unreachable!("v4"),
            }),
            changed_tx(&|tx| match tx {
                Transaction::V4 { expiry_height, .. } => expiry_height.0 += 1,
                _ => unreachable!("v4"),
            }),
            changed_tx(&|tx| {
                let swap = inputs_of(tx);
                swap.swap(0, last);
                // The emptiness stays where it was: only the outpoints and sequences move.
                let (first, other) = (swap[0].clone(), swap[last].clone());
                let script = |input: &transparent::Input| match input {
                    transparent::Input::PrevOut { unlock_script, .. } => unlock_script.clone(),
                    _ => unreachable!("no coinbase in the vectors"),
                };
                let (a, b) = (script(&first), script(&other));
                set_script_sig(&mut swap[0], b.as_raw_bytes());
                set_script_sig(&mut swap[last], a.as_raw_bytes());
            }),
            changed_coins(&|spent| spent[last].value = Amount::try_from(1).expect("valid")),
            changed_coins(&|spent| spent[last].lock_script = transparent::Script::new(&[0x51])),
            changed_coins(&|spent| {
                spent[0].value = Amount::try_from(7).expect("valid");
                spent.swap(0, last);
            }),
            digest_of(
                &transaction,
                ConsensusBranchId(u32::from(branch) ^ 1),
                &spent,
                &group_script,
            ),
            {
                let mut other = group_script.clone();
                other[1] ^= 1;
                digest_of(&transaction, branch, &spent, &other)
            },
        ];
        for (index, digest) in digests.iter().enumerate() {
            assert_ne!(*digest, base, "change {index}");
            assert!(!digests[..index].contains(digest), "change {index}");
        }

        // The leader's scriptSig is not covered: it holds the signature.
        let leader = inputs_of(&mut transaction.clone())
            .iter()
            .position(|input| matches!(input, transparent::Input::PrevOut { unlock_script, .. } if !unlock_script.as_raw_bytes().is_empty()))
            .expect("a leader");
        assert_eq!(
            changed_tx(&|tx| set_script_sig(&mut inputs_of(tx)[leader], &[0x52, 0x53])),
            base
        );
    }
}

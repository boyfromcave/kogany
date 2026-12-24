//! Guards for decisions an upstream sync must not change (`qa/UPSTREAM_DECISIONS.md`): Sprout
//! spends in the mempool. The verifier's half is `zakura-consensus` `transaction/tests/sync_guard.rs`.
//!
//! Copyright (c) 2026 The Ycash developers. Distributed under the MIT software license.

use std::sync::Arc;

use zakura_chain::{
    amount::Amount,
    block::Height,
    parameters::Network,
    primitives::Groth16Proof,
    serialization::ZcashDeserializeInto,
    sprout::JoinSplit,
    transaction::{JoinSplitData, LockTime, Transaction, UnminedTx, VerifiedUnminedTx},
    transparent::{self, Address},
};

use crate::components::mempool::{
    config::Config,
    error::MempoolError,
    storage::{SameEffectsTipRejectionError, Storage},
};

/// The mempool service.
mod service;

/// `testdata/sprout/joinsplit_spend.json`'s JoinSplit in a transaction paying `amount` zatoshis.
/// The storage checks no signature, so it is left empty.
fn sprout_spend(amount: i64) -> VerifiedUnminedTx {
    let doc: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testdata/sprout/joinsplit_spend.json"
    )))
    .expect("the fixture is JSON");
    let first: JoinSplit<Groth16Proof> = hex::decode(doc["joinSplit"].as_str().expect("a string"))
        .expect("hex")
        .zcash_deserialize_into()
        .expect("the JoinSplit parses");
    let fee = i64::from(first.vpub_new) - amount;
    let tx = Transaction::V4 {
        inputs: vec![],
        outputs: vec![transparent::Output::new(
            Amount::try_from(amount).expect("an amount"),
            Address::from_script_hash(Network::Mainnet.kind(), [0x42; 20]).script(),
        )],
        lock_time: LockTime::unlocked(),
        expiry_height: Height(0),
        joinsplit_data: Some(Box::new(JoinSplitData {
            first,
            rest: vec![],
            pub_key: [0; 32].into(),
            sig: [0; 64].into(),
        })),
        sapling_shielded_data: None,
        yugen: None,
    };
    VerifiedUnminedTx::new(
        UnminedTx::from(tx),
        Amount::try_from(fee).expect("a fee"),
        0,
        0,
        Arc::default(),
    )
    .expect("the fee is paid")
}

#[test]
fn sync_guard_the_mempool_stores_one_spend_of_a_sprout_nullifier() {
    let _init_guard = zakura_test::init();

    // Mainnet applies the standardness rules, regtest does not.
    for network in [Network::Mainnet, Network::new_regtest(Default::default())] {
        let mut storage = Storage::new_for_network(&Config::default(), &network);
        let (first, second) = (sprout_spend(900_000), sprout_spend(800_000));
        let (first_id, second_id) = (first.transaction.id(), second.transaction.id());
        assert_ne!(first_id, second_id);

        assert_eq!(
            storage.insert(first, Vec::new(), None),
            Ok(first_id),
            "{network}"
        );
        assert!(storage.contains_transaction_exact(&first_id.mined_id()));
        assert_eq!(
            storage.insert(second.clone(), Vec::new(), None),
            Err(MempoolError::StorageEffectsTip(
                SameEffectsTipRejectionError::SpendConflict
            )),
            "{network}"
        );
        assert!(!storage.contains_transaction_exact(&second_id.mined_id()));

        // Mined, the first leaves with its nullifier, and the second is a candidate again.
        storage.reject_and_remove_same_effects(
            &[first_id.mined_id()].into_iter().collect(),
            Vec::<Arc<Transaction>>::new(),
        );
        storage.clear_tip_rejections();
        assert_eq!(
            storage.insert(second, Vec::new(), None),
            Ok(second_id),
            "{network}"
        );
    }
}

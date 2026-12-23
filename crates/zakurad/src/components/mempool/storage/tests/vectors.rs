//! Fixed test vectors for mempool storage.
// kogany: the Zcash-fixture tests are not built with `ycash`, leaving their helpers unused.
#![cfg_attr(feature = "ycash", allow(unused_imports, dead_code))]
#![allow(clippy::unwrap_in_result)]

use std::{hint::black_box, iter, time::Instant};

use eyre::Result;

use transparent::OutPoint;
use zakura_chain::{
    amount::{Amount, NonNegative},
    block::{Block, Height},
    parameters::Network,
};

use zakura_chain::transparent;

use crate::components::mempool::storage::*;

use super::super::{config::Config, fixtures::TxFactory};
use zakura_chain::transaction::MEMPOOL_TRANSACTION_COST_THRESHOLD;

/// Eviction memory time used for tests. Most tests won't care about this
/// so we use a large enough value that will never be reached in the tests.
const EVICTION_MEMORY_TIME: Duration = Duration::from_secs(60 * 60);

/// Transaction count used in some tests to derive the mempool test size.
const MEMPOOL_TX_COUNT: usize = 4;

fn ironwood_action() -> zakura_chain::ironwood::Action {
    use proptest::{
        prelude::any,
        strategy::{Strategy, ValueTree},
        test_runner::TestRunner,
    };

    let mut runner = TestRunner::default();
    any::<zakura_chain::ironwood::Action>()
        .new_tree(&mut runner)
        .expect("test action strategy creates a value")
        .current()
}

fn ironwood_v6_tx(
    expiry_height: Height,
    action: zakura_chain::ironwood::Action,
) -> std::sync::Arc<zakura_chain::transaction::Transaction> {
    use zakura_chain::{
        at_least_one, ironwood,
        orchard::{self, tree},
        parameters::NetworkUpgrade,
        primitives::Halo2Proof,
        transaction::{LockTime, Transaction},
    };

    std::sync::Arc::new(Transaction::V6 {
        network_upgrade: NetworkUpgrade::Nu6_3,
        lock_time: LockTime::unlocked(),
        expiry_height,
        inputs: Vec::new(),
        outputs: Vec::new(),
        sapling_shielded_data: None,
        orchard_shielded_data: None,
        ironwood_shielded_data: Some(ironwood::ShieldedData {
            flags: orchard::Flags::ENABLE_SPENDS,
            value_balance: Amount::zero(),
            shared_anchor: tree::Root::default(),
            proof: Halo2Proof(vec![0; 4992]),
            actions: at_least_one![ironwood::AuthorizedAction {
                action,
                spend_auth_sig: [0u8; 64].into(),
            }],
            binding_sig: [0u8; 64].into(),
        }),
    })
}

fn verified_ironwood_v6_tx(
    expiry_height: Height,
    action: zakura_chain::ironwood::Action,
) -> zakura_chain::transaction::VerifiedUnminedTx {
    let miner_fee = Amount::try_from(1_000_000).expect("valid test fee");

    zakura_chain::transaction::VerifiedUnminedTx::new(
        ironwood_v6_tx(expiry_height, action).into(),
        miner_fee,
        0,
        0,
        std::sync::Arc::new(vec![]),
    )
    .expect("test transaction has a valid mempool fee")
}

#[test]
// kogany: refused upstream; Ycash accepts a Sprout spend (qa/UPSTREAM_DECISIONS.md).
#[cfg(not(feature = "ycash"))]
fn sprout_joinsplits_are_rejected_before_eviction_and_cached() {
    let _init_guard = zakura_test::init();
    let mut factory = TxFactory::new();
    let incumbent = factory.tx(10_000);
    let incumbent_id = incumbent.transaction.id();
    let incumbent_cost = incumbent.cost();
    let mut storage = Storage::new(&config::Config {
        tx_cost_limit: incumbent_cost,
        ..Default::default()
    });
    storage.insert(incumbent, Vec::new(), None).unwrap();
    let sprout = Network::Mainnet
        .unmined_transactions_in_blocks(..)
        .find(|tx| {
            matches!(
                tx.transaction.transaction().as_ref(),
                Transaction::V4 {
                    joinsplit_data: Some(_),
                    ..
                }
            )
        })
        .expect("mainnet test vectors include V4 Sprout transfers");
    let sprout_id = sprout.transaction.id();

    assert_eq!(
        storage.insert(sprout.clone(), Vec::new(), None),
        Err(MempoolError::NonStandardTransaction(
            NonStandardTransactionError::SproutJoinSplit,
        )),
    );
    let cached = MempoolError::StorageExactTip(ExactTipRejectionError::FailedStandard(
        NonStandardTransactionError::SproutJoinSplit,
    ));
    assert_eq!(storage.rejection_error(&sprout_id), Some(cached.clone()));
    assert_eq!(storage.insert(sprout, Vec::new(), None), Err(cached));
    assert_eq!(
        storage.tx_ids().collect::<HashSet<_>>(),
        HashSet::from([incumbent_id])
    );
    assert_eq!(storage.total_cost(), incumbent_cost);
    storage.verified.assert_dependency_groups_are_bounded();
}

#[test]
// kogany: Zcash Mainnet block and transaction vectors (NU5-and-later branch IDs, Zcash-only
// heights); not run on Ycash.
#[cfg(not(feature = "ycash"))]
fn oversized_policy_rejection_is_cached_by_exact_id() {
    let mut storage = Storage::new(&config::Config::default());
    let transaction = Network::Mainnet
        .unmined_transactions_in_blocks(..)
        .find(|transaction| transaction.transaction.id().auth_digest().is_some())
        .expect("mainnet test vectors contain a witnessed transaction");
    let tx_id = transaction.transaction.id();
    let rejection = NonStandardTransactionError::TransactionTooLarge {
        actual_bytes: 250_001,
        max_bytes: 250_000,
    };

    storage.reject_if_needed(
        tx_id,
        TransactionDownloadVerifyError::PolicyRejected(rejection.clone()),
    );

    assert_eq!(
        storage.rejection_error(&tx_id),
        Some(MempoolError::StorageExactTip(
            ExactTipRejectionError::FailedStandard(rejection)
        ))
    );

    let mut different_authorizing_data = tx_id;
    let different_auth_digest = different_authorizing_data
        .auth_digest_mut()
        .expect("test selected a witnessed transaction");
    different_auth_digest.0[0] ^= 1;
    assert_eq!(different_authorizing_data.mined_id(), tx_id.mined_id());
    assert!(!storage.contains_rejected(&different_authorizing_data));
}

#[test]
// kogany: Zcash Mainnet block and transaction vectors (NU5-and-later branch IDs, Zcash-only
// heights); not run on Ycash.
#[cfg(not(feature = "ycash"))]
fn mempool_storage_crud_exact_mainnet() {
    let _init_guard = zakura_test::init();

    let network = Network::Mainnet;

    // Create an empty storage instance
    let mut storage: Storage = Storage::new(&config::Config {
        tx_cost_limit: u64::MAX,
        eviction_memory_time: EVICTION_MEMORY_TIME,
        ..Default::default()
    });

    // Get one (1) unmined transaction
    let unmined_tx = network
        .unmined_transactions_in_blocks(..)
        .next_back()
        .expect("at least one unmined transaction");

    // Insert unmined tx into the mempool.
    let _ = storage.insert(unmined_tx.clone(), Vec::new(), None);

    // Check that it is in the mempool, and not rejected.
    assert!(storage.contains_transaction_exact(&unmined_tx.transaction.id().mined_id()));

    // Remove tx
    let removal_count = storage.remove_exact(&iter::once(unmined_tx.transaction.id()).collect());

    // Check that it is /not/ in the mempool.
    assert_eq!(removal_count, 1);
    assert!(!storage.contains_transaction_exact(&unmined_tx.transaction.id().mined_id()));
}

/// `transactions_exact` must not return a same-effects variant whose authorizing
/// data differs from the requested ID.
#[test]
// kogany: Zcash Mainnet block and transaction vectors (NU5-and-later branch IDs, Zcash-only
// heights); not run on Ycash.
#[cfg(not(feature = "ycash"))]
fn transactions_exact_ignores_different_authorizing_data() {
    let _init_guard = zakura_test::init();

    let mut storage: Storage = Storage::new(&config::Config {
        tx_cost_limit: u64::MAX,
        eviction_memory_time: EVICTION_MEMORY_TIME,
        ..Default::default()
    });
    let unmined_tx = Network::Mainnet
        .unmined_transactions_in_blocks(..)
        .find(|transaction| transaction.transaction.id().auth_digest().is_some())
        .expect("mainnet test vectors contain a witnessed transaction");
    let tx_id = unmined_tx.transaction.id();
    storage
        .insert(unmined_tx, Vec::new(), None)
        .expect("test transaction fits in the mempool");

    let mut different_authorizing_data = tx_id;
    different_authorizing_data
        .auth_digest_mut()
        .expect("test selected a witnessed transaction")
        .0[0] ^= 1;
    assert_eq!(different_authorizing_data.mined_id(), tx_id.mined_id());

    let exact: Vec<_> = storage
        .transactions_exact(HashSet::from([tx_id]))
        .map(UnminedTx::id)
        .collect();
    assert_eq!(exact, vec![tx_id]);
    assert_eq!(
        storage
            .transactions_exact(HashSet::from([different_authorizing_data]))
            .count(),
        0
    );
}

#[test]
fn mempool_storage_basic() -> Result<()> {
    let _init_guard = zakura_test::init();

    for network in Network::iter() {
        mempool_storage_basic_for_network(network)?;
    }

    Ok(())
}

fn mempool_storage_basic_for_network(network: Network) -> Result<()> {
    // Get transactions from the first 10 blocks of the Zcash blockchain
    let unmined_transactions: Vec<_> = network.unmined_transactions_in_blocks(..=10).collect();

    assert!(
        MEMPOOL_TX_COUNT < unmined_transactions.len(),
        "inconsistent MEMPOOL_TX_COUNT value for this test; decrease it"
    );

    // Use the sum of the costs of the first `MEMPOOL_TX_COUNT` transactions
    // as the cost limit
    let tx_cost_limit = unmined_transactions
        .iter()
        .take(MEMPOOL_TX_COUNT)
        .map(|tx| tx.cost())
        .sum();

    // Create an empty storage
    let mut storage: Storage = Storage::new(&config::Config {
        tx_cost_limit,
        ..Default::default()
    });

    // Insert them all to the storage
    let mut maybe_inserted_transactions = Vec::new();
    let mut some_rejected_transactions = Vec::new();
    for unmined_transaction in unmined_transactions.clone() {
        let result = storage.insert(unmined_transaction.clone(), Vec::new(), None);
        match result {
            Ok(_) => {
                // While the transaction was inserted here, it can be rejected later.
                maybe_inserted_transactions.push(unmined_transaction);
            }
            Err(_) => {
                // Other transactions can be evicted on a successful insert,
                // so not all rejected transactions will be added.
                some_rejected_transactions.push(unmined_transaction);
            }
        }
    }
    // We know the first MEMPOOL_TX_COUNT must have been inserted successfully.
    assert!(maybe_inserted_transactions.len() >= MEMPOOL_TX_COUNT);
    assert_eq!(
        some_rejected_transactions.len() + maybe_inserted_transactions.len(),
        unmined_transactions.len()
    );

    // Test if the actual number of inserted/rejected transactions is consistent.
    assert!(storage.verified.transaction_count() <= maybe_inserted_transactions.len());
    assert!(storage.rejected_transaction_count() >= some_rejected_transactions.len());

    // Test if rejected transactions were actually rejected.
    for tx in some_rejected_transactions.iter() {
        assert!(!storage.contains_transaction_exact(&tx.transaction.id().mined_id()));
    }

    // Query all the ids we have for rejected, get back `total - MEMPOOL_SIZE`
    let all_ids: HashSet<UnminedTxId> = unmined_transactions
        .iter()
        .map(|tx| tx.transaction.id())
        .collect();

    // Convert response to a `HashSet`, because the order of the response doesn't matter.
    let all_rejected_ids: HashSet<UnminedTxId> = storage.rejected_transactions(all_ids).collect();

    let some_rejected_ids = some_rejected_transactions
        .iter()
        .map(|tx| tx.transaction.id())
        .collect::<HashSet<_>>();

    // Test if the rejected transactions we have are a subset of the actually
    // rejected transactions.
    assert!(some_rejected_ids.is_subset(&all_rejected_ids));

    Ok(())
}

#[test]
// kogany: Zcash Mainnet block and transaction vectors (NU5-and-later branch IDs, Zcash-only
// heights); not run on Ycash.
#[cfg(not(feature = "ycash"))]
fn mempool_storage_crud_same_effects_mainnet() {
    let _init_guard = zakura_test::init();

    let network = Network::Mainnet;

    // Create an empty storage instance
    let mut storage: Storage = Storage::new(&config::Config {
        tx_cost_limit: 160_000_000,
        eviction_memory_time: EVICTION_MEMORY_TIME,
        ..Default::default()
    });

    // Get one (1) unmined transaction
    let unmined_tx_1 = network
        .unmined_transactions_in_blocks(..)
        .next_back()
        .expect("at least one unmined transaction");

    // Insert unmined tx into the mempool.
    let _ = storage.insert(unmined_tx_1.clone(), Vec::new(), None);

    // Check that it is in the mempool, and not rejected.
    assert!(storage.contains_transaction_exact(&unmined_tx_1.transaction.id().mined_id()));

    // Reject and remove mined tx
    let removal_count = storage
        .reject_and_remove_same_effects(
            &iter::once(unmined_tx_1.transaction.id().mined_id()).collect(),
            vec![unmined_tx_1.transaction.transaction().clone()],
        )
        .total_len();

    // Check that it is /not/ in the mempool as a verified transaction.
    assert_eq!(removal_count, 1);
    assert!(!storage.contains_transaction_exact(&unmined_tx_1.transaction.id().mined_id()));

    // Check that it's rejection is cached in the chain_rejected_same_effects' `Mined` eviction list.
    assert_eq!(
        storage.rejection_error(&unmined_tx_1.transaction.id()),
        Some(SameEffectsChainRejectionError::Mined.into())
    );
    assert_eq!(
        storage.insert(unmined_tx_1, Vec::new(), None),
        Err(SameEffectsChainRejectionError::Mined.into())
    );

    // Get a different unmined transaction
    let unmined_tx_2 = network
        .unmined_transactions_in_blocks(1..)
        .find(|tx| {
            let transaction = tx.transaction.transaction();
            !transaction.has_sprout_joinsplit_data()
                && transaction.spent_outpoints().next().is_some()
        })
        .expect("test vectors contain a non-Sprout transaction spending a transparent outpoint");

    // Insert unmined tx into the mempool.
    assert_eq!(
        storage.insert(unmined_tx_2.clone(), Vec::new(), None),
        Ok(unmined_tx_2.transaction.id())
    );

    // Check that it is in the mempool, and not rejected.
    assert!(storage.contains_transaction_exact(&unmined_tx_2.transaction.id().mined_id()));

    // Reject and remove duplicate spend tx
    let removal_count = storage
        .reject_and_remove_same_effects(
            &HashSet::new(),
            vec![unmined_tx_2.transaction.transaction().clone()],
        )
        .total_len();

    // Check that it is /not/ in the mempool as a verified transaction.
    assert_eq!(removal_count, 1);
    assert!(!storage.contains_transaction_exact(&unmined_tx_2.transaction.id().mined_id()));

    // Check that it's rejection is cached in the chain_rejected_same_effects' `SpendConflict` eviction list.
    assert_eq!(
        storage.rejection_error(&unmined_tx_2.transaction.id()),
        Some(SameEffectsChainRejectionError::DuplicateSpend.into())
    );
    assert_eq!(
        storage.insert(unmined_tx_2, Vec::new(), None),
        Err(SameEffectsChainRejectionError::DuplicateSpend.into())
    );
}

#[test]
fn mempool_removes_ironwood_duplicate_spends() {
    let _init_guard = zakura_test::init();

    let mut storage: Storage = Storage::new(&config::Config {
        tx_cost_limit: 160_000_000,
        eviction_memory_time: EVICTION_MEMORY_TIME,
        ..Default::default()
    });

    let action = ironwood_action();
    let mempool_tx = verified_ironwood_v6_tx(Height(1), action.clone());
    let mempool_id = mempool_tx.transaction.id();

    assert_eq!(
        storage.insert(mempool_tx.clone(), Vec::new(), None),
        Ok(mempool_id)
    );
    assert!(storage.contains_transaction_exact(&mempool_id.mined_id()));

    let removal_count = storage
        .reject_and_remove_same_effects(&HashSet::new(), vec![ironwood_v6_tx(Height(2), action)])
        .total_len();

    assert_eq!(removal_count, 1);
    assert!(!storage.contains_transaction_exact(&mempool_id.mined_id()));
    assert_eq!(
        storage.rejection_error(&mempool_id),
        Some(SameEffectsChainRejectionError::DuplicateSpend.into())
    );
    assert_eq!(
        storage.insert(mempool_tx, Vec::new(), None),
        Err(SameEffectsChainRejectionError::DuplicateSpend.into())
    );
}

#[test]
fn mempool_rejects_ironwood_conflict_on_insert() {
    let _init_guard = zakura_test::init();

    let mut storage: Storage = Storage::new(&config::Config {
        tx_cost_limit: 160_000_000,
        eviction_memory_time: EVICTION_MEMORY_TIME,
        ..Default::default()
    });

    let action = ironwood_action();
    let first_mempool_tx = verified_ironwood_v6_tx(Height(1), action.clone());
    let second_mempool_tx = verified_ironwood_v6_tx(Height(2), action);

    let first_mempool_id = first_mempool_tx.transaction.id();
    let second_mempool_id = second_mempool_tx.transaction.id();

    assert_eq!(
        storage.insert(first_mempool_tx, Vec::new(), None),
        Ok(first_mempool_id)
    );

    assert_eq!(
        storage.insert(second_mempool_tx, Vec::new(), None),
        Err(SameEffectsTipRejectionError::SpendConflict.into())
    );

    assert!(storage.contains_transaction_exact(&first_mempool_id.mined_id()));
    assert!(!storage.contains_transaction_exact(&second_mempool_id.mined_id()));
    assert_eq!(
        storage.rejection_error(&second_mempool_id),
        Some(SameEffectsTipRejectionError::SpendConflict.into())
    );
}

#[test]
fn mempool_expired_basic() -> Result<()> {
    let _init_guard = zakura_test::init();
    for network in Network::iter() {
        mempool_expired_basic_for_network(network)?;
    }
    Ok(())
}

fn mempool_expired_basic_for_network(network: Network) -> Result<()> {
    // Create an empty storage
    let mut storage: Storage = Storage::new(&config::Config {
        tx_cost_limit: 160_000_000,
        eviction_memory_time: EVICTION_MEMORY_TIME,
        ..Default::default()
    });

    let block: Block = network.test_block(982681, 925483).unwrap();

    // Get a test transaction
    let tx = &*(block.transactions[1]).clone();

    // Change the expiration height of the test transaction
    let mut tx = tx.clone();
    *tx.expiry_height_mut() = zakura_chain::block::Height(1);

    let tx_id = tx.unmined_id();

    // Insert the transaction into the mempool, with a fake zero miner fee and sigops
    storage.insert(
        VerifiedUnminedTx::new(
            tx.into(),
            Amount::try_from(1_000_000).expect("valid amount"),
            0,
            0,
            std::sync::Arc::new(vec![]),
        )
        .expect("verification should pass"),
        Vec::new(),
        None,
    )?;

    assert_eq!(storage.transaction_count(), 1);

    // Get everything available in mempool now
    let everything_in_mempool: HashSet<UnminedTxId> = storage.tx_ids().collect();
    assert_eq!(everything_in_mempool.len(), 1);
    assert!(everything_in_mempool.contains(&tx_id));

    // remove_expired_transactions() will return what was removed
    //
    // kogany (W6-c): on Ycash a transaction is expired once the tip is past its expiry height
    // (ycashd `removeExpired`), so the tip here is one higher.
    let tip = if cfg!(feature = "ycash") {
        Height(2)
    } else {
        Height(1)
    };
    let expired = storage.remove_expired_transactions(tip);
    assert!(expired.contains(&tx_id));
    let everything_in_mempool: HashSet<UnminedTxId> = storage.tx_ids().collect();
    assert_eq!(everything_in_mempool.len(), 0);

    Ok(())
}

#[test]
fn mempool_expiration_reports_removed_dependent_transactions() -> Result<()> {
    let _init_guard = zakura_test::init();
    let mut storage = Storage::new(&config::Config {
        tx_cost_limit: 160_000_000,
        eviction_memory_time: EVICTION_MEMORY_TIME,
        ..Default::default()
    });
    let block: Block = Network::Mainnet.test_block(982681, 925483).unwrap();

    let mut parent = block.transactions[1].as_ref().clone();
    *parent.expiry_height_mut() = Height(1);
    let parent_id = parent.unmined_id();
    let parent_mined_id = parent_id.mined_id();
    assert!(
        !parent.outputs().is_empty(),
        "test parent transaction should have an output"
    );

    let mut dependent = block.transactions[2].as_ref().clone();
    *dependent.expiry_height_mut() = Height(2);
    let dependent_id = dependent.unmined_id();

    let verified = |tx| {
        VerifiedUnminedTx::new(
            tx,
            Amount::try_from(1_000_000).expect("valid amount"),
            0,
            0,
            std::sync::Arc::new(vec![]),
        )
        .expect("verification should pass")
    };

    storage.insert(verified(parent.into()), Vec::new(), None)?;
    storage.insert(
        verified(dependent.into()),
        vec![OutPoint::from_usize(parent_mined_id, 0)],
        None,
    )?;

    // kogany (W6-c): on Ycash the parent expires once the tip passes its expiry height.
    let tip = if cfg!(feature = "ycash") {
        Height(2)
    } else {
        Height(1)
    };
    let removed = storage.remove_expired_transactions(tip);

    assert_eq!(removed, HashSet::from([parent_id, dependent_id]));
    assert_eq!(storage.transaction_count(), 0);

    Ok(())
}

/// Check that the transaction dependencies are updated when transactions with spent mempool outputs
/// are inserted into storage, and that the `Storage.remove()` method also removes any transactions
/// that directly or indirectly spend outputs of a removed transaction.
#[test]
fn mempool_removes_dependent_transactions() -> Result<()> {
    let network = Network::Mainnet;

    // Create an empty storage
    let mut storage: Storage = Storage::new(&config::Config {
        tx_cost_limit: 160_000_000,
        eviction_memory_time: EVICTION_MEMORY_TIME,
        ..Default::default()
    });

    // Each transaction spends the previous one, so the chain stops at the ancestor limit.
    let unmined_txs_with_transparent_outputs = || {
        network
            .unmined_transactions_in_blocks(..)
            .filter(|tx| {
                // treat outputs < 100 zatoshis as "dust" for these tests, we want them out
                let dust_threshold: Amount<NonNegative> =
                    Amount::try_from(100u64).expect("valid amount");
                !tx.transaction.transaction().outputs().is_empty()
                    && tx
                        .transaction
                        .transaction()
                        .outputs()
                        .iter()
                        .all(|out| out.value >= dust_threshold)
            })
            .take(MAX_MEMPOOL_ANCESTORS + 1)
    };

    let mut fake_spent_outpoints: Vec<OutPoint> = Vec::new();
    let mut expected_transaction_dependencies = HashMap::new();
    let mut expected_transaction_dependents = HashMap::new();
    for unmined_tx in unmined_txs_with_transparent_outputs() {
        let tx_id = unmined_tx.transaction.id().mined_id();
        let num_outputs = unmined_tx.transaction.transaction().outputs().len();

        if let Some(&fake_spent_outpoint) = fake_spent_outpoints.first() {
            expected_transaction_dependencies
                .insert(tx_id, [fake_spent_outpoint.hash].into_iter().collect());
            expected_transaction_dependents
                .insert(fake_spent_outpoint.hash, [tx_id].into_iter().collect());
        }

        storage
            .insert(unmined_tx.clone(), fake_spent_outpoints, None)
            .expect("should insert transaction");

        // Add up to 5 of this transaction's outputs as fake spent outpoints for the next transaction
        fake_spent_outpoints = (0..num_outputs.min(5))
            .map(|i| OutPoint::from_usize(tx_id, i))
            .collect();
    }

    assert_eq!(
        storage.transaction_dependencies().dependencies().len(),
        unmined_txs_with_transparent_outputs()
            .count()
            .checked_sub(1)
            .expect("at least one unmined transaction with transparent outputs"),
        "should have an entry all inserted txns except the first one"
    );

    assert_eq!(
        storage.transaction_dependencies().dependencies(),
        &expected_transaction_dependencies,
        "should have expected transaction dependencies"
    );

    assert_eq!(
        storage.transaction_dependencies().dependents(),
        &expected_transaction_dependents,
        "should have expected transaction dependents"
    );

    // Remove the first transaction and check that everything in storage is emptied.
    let first_tx = unmined_txs_with_transparent_outputs()
        .next()
        .expect("at least one unmined transaction with transparent outputs");

    let expected_num_removed = storage.transaction_count();
    let num_removed = storage.remove_exact(&[first_tx.transaction.id()].into_iter().collect());

    assert_eq!(
        num_removed, expected_num_removed,
        "remove_exact should total storage transaction count"
    );

    assert!(
        storage.transaction_dependencies().dependencies().is_empty(),
        "tx deps should be empty"
    );

    assert_eq!(
        storage.transaction_count(),
        0,
        "verified set should be empty"
    );

    Ok(())
}

// ---- Policy function unit tests ----

use super::super::policy::{p2pk_lock_script, p2pkh_lock_script, p2sh_lock_script};

#[test]
fn standard_script_kind_classifies_p2pkh() {
    let _init_guard = zakura_test::init();
    let script = p2pkh_lock_script(&[0xaa; 20]);
    let kind = super::super::policy::standard_script_kind(&script);
    assert!(
        matches!(
            kind,
            Some(zcash_script::solver::ScriptKind::PubKeyHash { .. })
        ),
        "P2PKH script should be classified as PubKeyHash"
    );
}

#[test]
fn standard_script_kind_classifies_p2sh() {
    let _init_guard = zakura_test::init();
    let script = p2sh_lock_script(&[0xbb; 20]);
    let kind = super::super::policy::standard_script_kind(&script);
    assert!(
        matches!(
            kind,
            Some(zcash_script::solver::ScriptKind::ScriptHash { .. })
        ),
        "P2SH script should be classified as ScriptHash"
    );
}

#[test]
fn standard_script_kind_classifies_op_return() {
    let _init_guard = zakura_test::init();
    // OP_RETURN followed by data
    let script = transparent::Script::new(&[0x6a, 0x04, 0xde, 0xad, 0xbe, 0xef]);
    let kind = super::super::policy::standard_script_kind(&script);
    assert!(
        matches!(
            kind,
            Some(zcash_script::solver::ScriptKind::NullData { .. })
        ),
        "OP_RETURN script should be classified as NullData"
    );
}

#[test]
fn standard_script_kind_classifies_p2pk() {
    let _init_guard = zakura_test::init();
    // Compressed pubkey starts with 0x02 or 0x03
    let mut pubkey = [0x02; 33];
    pubkey[1..].fill(0xaa);
    let script = p2pk_lock_script(&pubkey);
    let kind = super::super::policy::standard_script_kind(&script);
    assert!(
        matches!(kind, Some(zcash_script::solver::ScriptKind::PubKey { .. })),
        "P2PK script should be classified as PubKey"
    );
}

#[test]
fn standard_script_kind_rejects_nonstandard() {
    let _init_guard = zakura_test::init();
    // Random garbage bytes should not be a standard script
    let script = transparent::Script::new(&[0xff, 0xfe, 0xfd]);
    let kind = super::super::policy::standard_script_kind(&script);
    assert!(
        kind.is_none(),
        "non-standard script should be classified as None"
    );
}

/// kogany (Y13, KY-25; review M-1; N-D19): a bundle a peer relayed without proofs is refused
/// `bad-yugen-bundle-proofs-missing` as a refusal that may follow from the proofs
/// (`corruption_possible`), so it is not kept: the copy another peer relays with its proofs is
/// still fetched (ycashd keeps it out of `recentRejects`, ycash6 doc/yugen-node.md N-D19). The node's
/// own submission forgets a kept refusal (ycashd's `sendrawtransaction` never reads
/// `recentRejects`). Any other Yugen refusal stands for the local submission too; a node-local
/// fault (`yugen-state-unavailable`, review L-a) is never kept.
#[test]
#[cfg(feature = "yugen")]
fn a_bundle_refused_for_missing_proofs_is_not_kept() {
    use zakura_chain::transaction::{self, UnminedTxId};
    use zakura_consensus::error::TransactionError;

    let refused_with =
        |reason: &'static str, corruption_possible: bool| TransactionDownloadVerifyError::Invalid {
            error: TransactionError::YugenRejected {
                reason,
                score: 0,
                corruption_possible,
            },
            advertiser_addr: None,
            tip_height: Some(Height(160)),
            transaction_version: 4,
            transaction_network_upgrade: None,
            retried_after_tip_reset: false,
        };
    let refused = |reason: &'static str| refused_with(reason, false);
    let mut storage = Storage::new(&config::Config::default());
    let bundle = UnminedTxId::from_legacy_id(transaction::Hash([0x25; 32]));
    storage.reject_if_needed(
        bundle,
        refused_with("bad-yugen-bundle-proofs-missing", true),
    );
    assert!(!storage.contains_rejected(&bundle));
    assert!(storage.should_download_or_verify(bundle).is_ok());
    // ycash6 PR #172 review 2: nor is a copy padded over the template budget (its proofs are
    // outside the txid), so the honest copy from another peer is still fetched.
    storage.reject_if_needed(
        bundle,
        refused_with("yugen-bundle-over-template-budget", true),
    );
    assert!(!storage.contains_rejected(&bundle));
    assert!(storage.should_download_or_verify(bundle).is_ok());

    // A kept refusal: the local path (`Queue`: `sendrawtransaction`, `yugen_submitbundle`)
    // forgets it first.
    let kept = UnminedTxId::from_legacy_id(transaction::Hash([0x24; 32]));
    storage.reject_if_needed(kept, refused("bad-yugen-bundle-proofs-missing"));
    assert!(storage.contains_rejected(&kept));
    storage.forget_local_resubmission_rejection(&kept);
    assert!(!storage.contains_rejected(&kept));

    let other = UnminedTxId::from_legacy_id(transaction::Hash([0x26; 32]));
    storage.reject_if_needed(other, refused("bad-yugen-anchor"));
    storage.forget_local_resubmission_rejection(&other);
    assert!(storage.contains_rejected(&other), "another refusal stands");

    let fault = UnminedTxId::from_legacy_id(transaction::Hash([0x27; 32]));
    storage.reject_if_needed(fault, refused("yugen-state-unavailable"));
    assert!(
        !storage.contains_rejected(&fault),
        "a local fault is not kept"
    );
}

/// kogany (Yugen, mempool policy, lead architect 2026-12-04): ycashd's `-yugenleafpoolbytes`
/// (`yugen.leaf_pool_bytes`). The pooled leaves' bytes are capped; a leaf over the cap is refused
/// `yugen-leaf-pool-full` and not cached, so it is taken once there is room; bundles are never
/// counted or refused; the count follows insertions and removals (ycash6
/// `Yugen.LeafPoolCapCountsLeavesOnly`).
#[test]
#[cfg(feature = "yugen")]
fn the_leaf_pool_cap_counts_leaves_only_and_is_not_cached() {
    use std::sync::Arc;
    use zakura_chain::{
        amount::Amount,
        serialization::ZcashDeserializeInto,
        transaction::{Transaction, UnminedTx, VerifiedUnminedTx},
    };

    let _init_guard = zakura_test::init();
    let vector = |name: &str| -> Transaction {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/yugen/yv/transactions.json");
        let doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).expect("read")).expect("JSON");
        let v = doc["transactions"]
            .as_array()
            .expect("transactions")
            .iter()
            .find(|v| v["name"] == name)
            .expect("the vector exists")
            .clone();
        hex::decode(v["encoding"].as_str().expect("hex"))
            .expect("hex")
            .zcash_deserialize_into()
            .expect("the vector parses")
    };
    // Leaves with distinct nullifiers (distinct txids, no pool conflict).
    let leaf = |k: u8| -> VerifiedUnminedTx {
        let mut tx = vector("leaf-plain");
        if let Transaction::V4 {
            yugen: Some(field), ..
        } = &mut tx
        {
            // Both nullifiers (bytes 4..68, §7.1), so neither is shared with another leaf.
            for b in &mut field.transfer[4..68] {
                *b ^= k;
            }
        }
        assert!(tx.is_yugen() && !tx.is_yugen_bundle());
        VerifiedUnminedTx::new(
            UnminedTx::from(tx),
            Amount::try_from(100_000).expect("fee"),
            0,
            0,
            Arc::new(Vec::new()),
        )
        .expect("the fee is enough")
    };
    let (l1, l2, l3) = (leaf(1), leaf(2), leaf(3));
    let size = l1.transaction.size() as u64;
    let bundle_tx = vector("bundle-plain");
    assert!(bundle_tx.is_yugen_bundle());
    let bundle = VerifiedUnminedTx::new(
        UnminedTx::from(bundle_tx),
        Amount::try_from(100_000).expect("fee"),
        0,
        0,
        Arc::new(Vec::new()),
    )
    .expect("the fee is enough");

    let mut storage = Storage::new(&config::Config {
        tx_cost_limit: u64::MAX,
        eviction_memory_time: EVICTION_MEMORY_TIME,
        ..Default::default()
    });
    assert_eq!(
        storage.yugen_leaf_pool_bytes,
        kogany_yugen::relay::DEFAULT_LEAF_POOL_BYTES
    );
    storage.yugen_leaf_pool_bytes = 2 * size;
    let handle = storage.yugen_leaf_bytes_handle();
    let id1 = l1.transaction.id();
    let id3 = l3.transaction.id();

    storage
        .insert(l1, Vec::new(), None)
        .expect("the first leaf fits");
    storage
        .insert(bundle, Vec::new(), None)
        .expect("a bundle is not counted");
    assert_eq!(storage.yugen_leaf_bytes(), size);
    storage
        .insert(l2, Vec::new(), None)
        .expect("the second leaf fits, exactly at the cap");
    assert_eq!(storage.yugen_leaf_bytes(), 2 * size);
    assert_eq!(
        handle.load(std::sync::atomic::Ordering::Relaxed),
        2 * size,
        "the download task's handle follows the storage"
    );

    assert_eq!(
        storage.insert(l3.clone(), Vec::new(), None),
        Err(MempoolError::YugenLeafPoolFull)
    );
    assert!(!storage.contains_rejected(&id3), "capacity is not cached");
    assert!(storage.should_download_or_verify(id3).is_ok());

    // Room again once a leaf leaves the pool.
    assert_eq!(storage.remove_exact(&iter::once(id1).collect()), 1);
    assert_eq!(storage.yugen_leaf_bytes(), size);
    storage
        .insert(l3, Vec::new(), None)
        .expect("the refused leaf is taken once there is room");
    assert_eq!(storage.yugen_leaf_bytes(), 2 * size);

    storage.clear();
    assert_eq!(storage.yugen_leaf_bytes(), 0);
    assert_eq!(handle.load(std::sync::atomic::Ordering::Relaxed), 0);
}

/// kogany, Sapling no-deposit (cross-line contract rule 6, ycashd `removeSaplingDeposits`):
/// where the next block is at or above the no-deposit height, every transaction whose Sapling
/// value balance is negative leaves the mempool with its descendants; the others stay. Below the
/// height, and on a network without one, nothing is removed. The transactions are the shared
/// vectors' (`testdata/yellowback/sapling_no_deposit_vectors.json`).
#[test]
#[cfg(feature = "yugen")]
fn sapling_deposits_and_descendants_leave_from_the_no_deposit_height() {
    use std::sync::Arc;
    use zakura_chain::{
        amount::Amount,
        parameters::testnet::{ConfiguredActivationHeights, RegtestParameters},
        serialization::ZcashDeserializeInto,
        transaction::{Transaction, UnminedTx, VerifiedUnminedTx},
    };

    let _init_guard = zakura_test::init();
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/yellowback/sapling_no_deposit_vectors.json");
    let doc: serde_json::Value =
        serde_json::from_slice(&std::fs::read(path).expect("read")).expect("JSON");
    let verified = |name: &str| -> VerifiedUnminedTx {
        let case = doc["cases"]
            .as_array()
            .expect("cases")
            .iter()
            .find(|case| case["name"] == name)
            .expect("the case exists");
        let tx: Transaction = hex::decode(case["hex"].as_str().expect("hex"))
            .expect("hex")
            .zcash_deserialize_into()
            .expect("the vector parses");
        VerifiedUnminedTx::new(
            UnminedTx::from(tx),
            Amount::try_from(100_000).expect("fee"),
            0,
            0,
            Arc::new(Vec::new()),
        )
        .expect("the fee is enough")
    };
    let with_no_deposit = |w: Option<u32>| {
        Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
            overwinter: Some(1),
            sapling: Some(1),
            blossom: Some(1),
            heartwood: Some(1),
            canopy: Some(1),
            vault: Some(16),
            yugen: Some(32),
            pq_coinbase_step2: Some(40),
            sapling_no_deposit: w,
            ..Default::default()
        }))
    };
    let network = with_no_deposit(Some(50));

    // The deposit with a transparent output added, which the descendant below spends (the vector
    // has none; the mempool records a spend of an output it holds).
    let deposit = {
        let case = doc["cases"][0].clone();
        assert_eq!(case["name"], "deposit");
        let mut tx: Transaction = hex::decode(case["hex"].as_str().expect("hex"))
            .expect("hex")
            .zcash_deserialize_into()
            .expect("the vector parses");
        if let Transaction::V4 { outputs, .. } = &mut tx {
            outputs.push(transparent::Output {
                value: Amount::try_from(1_000_000).expect("an amount"),
                lock_script: transparent::Script::new(
                    &[&[0x76, 0xa9, 0x14][..], &[0x12; 20], &[0x88, 0xac]].concat(),
                ),
            });
        }
        assert!(
            i64::from(tx.sapling_value_balance().sapling_amount()) < 0,
            "still a deposit"
        );
        VerifiedUnminedTx::new(
            UnminedTx::from(tx),
            Amount::try_from(100_000).expect("fee"),
            0,
            0,
            Arc::new(Vec::new()),
        )
        .expect("the fee is enough")
    };
    let minus_one = verified("vb-minus-one");
    let change = verified("withdraw-with-sapling-change");
    let child = verified("transparent-only");
    let id = |tx: &VerifiedUnminedTx| tx.transaction.id();

    let mut storage = Storage::new(&config::Config {
        tx_cost_limit: u64::MAX,
        eviction_memory_time: EVICTION_MEMORY_TIME,
        ..Default::default()
    });
    for tx in [&deposit, &minus_one, &change] {
        storage
            .insert(tx.clone(), Vec::new(), None)
            .expect("inserted");
    }
    // A descendant of the deposit (it spends the deposit's output 0, as the mempool records it).
    storage
        .insert(
            child.clone(),
            vec![OutPoint::from_usize(id(&deposit).mined_id(), 0)],
            None,
        )
        .expect("inserted");
    assert_eq!(storage.transaction_count(), 4);

    // Below the height, and with no height, nothing leaves.
    for next in [Height(1), Height(49)] {
        assert!(storage.remove_sapling_deposits(&network, next).is_empty());
    }
    for next in [Height(50), Height(1_000)] {
        assert!(storage
            .remove_sapling_deposits(&with_no_deposit(None), next)
            .is_empty());
    }
    assert_eq!(storage.transaction_count(), 4);

    // The next block is at the height: both deposits and the descendant leave; the withdrawal
    // with Sapling change stays.
    let removed = storage.remove_sapling_deposits(&network, Height(50));
    assert_eq!(
        removed,
        [id(&deposit), id(&minus_one), id(&child)]
            .into_iter()
            .collect::<HashSet<_>>()
    );
    assert_eq!(storage.transaction_count(), 1);
    assert!(storage.contains_transaction_exact(&id(&change).mined_id()));
    // Above it there is nothing left to remove.
    assert!(storage
        .remove_sapling_deposits(&network, Height(51))
        .is_empty());
}

#[test]
fn same_effects_lookup_returns_only_requested_stored_transactions() {
    let mut factory = TxFactory::new();
    let mut storage = Storage::new(&Config::default());
    let transactions = [factory.tx(10_000), factory.tx(10_000), factory.tx(10_000)];
    let ids = transactions.each_ref().map(|tx| tx.transaction.id());
    for tx in transactions {
        storage.insert(tx, Vec::new(), None).unwrap();
    }
    let missing = factory.tx(10_000).transaction.id().mined_id();
    let requested = HashSet::from([ids[0].mined_id(), missing, ids[2].mined_id()]);
    let found: HashSet<_> = storage
        .transactions_same_effects(requested)
        .map(UnminedTx::id)
        .collect();
    assert_eq!(found, HashSet::from([ids[0], ids[2]]));
    assert_eq!(storage.transactions_same_effects(HashSet::new()).count(), 0);
    assert_eq!(
        storage
            .transactions_same_effects(HashSet::from([missing]))
            .count(),
        0
    );
}

/// Compares selection cost at realistic pool sizes. Run the same harness on
/// control and candidate; request-set cloning is included in both timings.
#[test]
#[ignore = "manual performance measurement; run with --release --ignored --nocapture"]
#[allow(clippy::print_stdout, reason = "manual benchmark results")]
fn benchmark_mempool_txid_lookup() {
    const ITERATIONS: u32 = 500;
    const SAMPLES: usize = 21;
    let config = Config::default();
    let default_count = config.tx_cost_limit / MEMPOOL_TRANSACTION_COST_THRESHOLD;
    let mut factory = TxFactory::new();
    for count in [0, default_count / 8, default_count] {
        let mut storage = Storage::new(&config);
        let mut stored = Vec::new();
        for _ in 0..count {
            let tx = factory.tx(10_000);
            stored.push(tx.transaction.id().mined_id());
            storage.insert(tx, Vec::new(), None).unwrap();
        }
        let missing = factory.tx(10_000).transaction.id().mined_id();
        let hit = stored.first().copied().unwrap_or(missing);
        let mixed = stored.iter().copied().take(15).chain([missing]).collect();
        for (name, requested) in [
            ("hit", HashSet::from([hit])),
            ("miss", HashSet::from([missing])),
            ("mixed", mixed),
        ] {
            let expected = storage.transactions_same_effects(requested.clone()).count();
            let mut samples = Vec::with_capacity(SAMPLES);
            for _ in 0..SAMPLES {
                let start = Instant::now();
                for _ in 0..ITERATIONS {
                    let found = storage
                        .transactions_same_effects(black_box(requested.clone()))
                        .count();
                    assert_eq!(black_box(found), expected);
                }
                samples.push(start.elapsed() / ITERATIONS);
            }
            samples.sort();
            println!(
                "lookup transactions={count} case={name} median_ns={} min_ns={} max_ns={}",
                samples[SAMPLES / 2].as_nanos(),
                samples[0].as_nanos(),
                samples[SAMPLES - 1].as_nanos(),
            );
        }
    }
}

//! kogany S5: ycashd's ZIP-401 random eviction (`src/mempool_limit.cpp`), the Ycash build's.

use std::{collections::HashSet, sync::Arc};

use zakura_chain::{
    amount::Amount,
    block::Height,
    transaction::{
        LockTime, Transaction, UnminedTx, UnminedTxId, VerifiedUnminedTx,
        MEMPOOL_TRANSACTION_COST_THRESHOLD,
    },
    transparent::{self, OutPoint},
};

use crate::components::mempool::storage::{
    config,
    fixtures::TxFactory,
    verified_set::{
        MAX_MEMPOOL_ANCESTORS, YCASHD_ANCESTOR_LIMIT, YCASHD_ANCESTOR_SIZE_LIMIT,
        YCASHD_DESCENDANT_LIMIT, YCASHD_DESCENDANT_SIZE_LIMIT,
    },
    ExactTipRejectionError, SameEffectsTipRejectionError, Storage,
};

/// The ZIP-401 cost of every transaction that [`TxFactory`] builds without padding.
const COST: u64 = MEMPOOL_TRANSACTION_COST_THRESHOLD;

/// Returns a storage whose cost limit fits `count` transactions of cost [`COST`].
fn storage_for(count: u64) -> Storage {
    Storage::new(&config::Config {
        tx_cost_limit: count * COST,
        ..Default::default()
    })
}

/// Inserts `tx` into `storage` and returns its id, panicking if the insert fails.
fn insert(storage: &mut Storage, tx: &VerifiedUnminedTx, spent: Vec<OutPoint>) -> UnminedTxId {
    storage
        .insert(tx.clone(), spent, None)
        .expect("test transaction fits in the mempool")
}

/// Returns the ids of the transactions in `storage`.
fn ids(storage: &Storage) -> HashSet<UnminedTxId> {
    storage.tx_ids().collect()
}

/// Returns the first transparent outpoint that `tx` creates.
fn first_output(tx: &VerifiedUnminedTx) -> OutPoint {
    OutPoint::from_usize(tx.transaction.id().mined_id(), 0)
}

/// kogany S5: the Ycash build evicts as ycashd's ZIP-401 limiter does (`src/mempool_limit.cpp`):
/// the newcomer is admitted whatever its fee and exactly one stored transaction leaves per
/// round, refused afterwards as recently evicted.
#[test]
fn ycash_zip401_admits_newcomer_and_evicts_one_at_random() {
    let _init_guard = zakura_test::init();
    let mut factory = TxFactory::new();
    let mut storage = storage_for(3);

    let stored: HashSet<_> = [30_000, 20_000, 10_000]
        .into_iter()
        .map(|fee| insert(&mut storage, &factory.tx(fee), vec![]))
        .collect();

    let newcomer = factory.tx(1_000);
    let (result, evicted) = storage.insert_with_evicted_ids(newcomer.clone(), vec![], None);

    assert_eq!(result, Ok(newcomer.transaction.id()));
    assert_eq!(evicted.len(), 1);
    let victim = *evicted.iter().next().unwrap();
    assert!(stored.contains(&victim));
    assert_eq!(ids(&storage).len(), 3);
    assert_eq!(
        storage.rejection_error(&victim),
        Some(ExactTipRejectionError::Evicted.into()),
    );
}

/// kogany S5: ZIP-401 eviction never draws the newcomer's mempool ancestors.
#[test]
fn ycash_zip401_keeps_the_newcomers_ancestors() {
    let _init_guard = zakura_test::init();
    let mut factory = TxFactory::new();
    let mut storage = storage_for(2);

    let parent_tx = factory.tx_with(10_000, 1, 0);
    let parent = insert(&mut storage, &parent_tx, vec![]);
    let other = insert(&mut storage, &factory.tx(10_000), vec![]);
    let child = factory.tx(10_000);
    let (result, evicted) =
        storage.insert_with_evicted_ids(child.clone(), vec![first_output(&parent_tx)], None);

    assert_eq!(result, Ok(child.transaction.id()));
    assert_eq!(evicted, [other].into());
    assert_eq!(ids(&storage), [parent, child.transaction.id()].into());
}

/// The newcomer's ancestors, its parent's parent too, are never evicted for it: with nothing else
/// to evict it is refused.
#[test]
fn sync_guard_zip401_never_evicts_an_ancestor() {
    let _init_guard = zakura_test::init();
    let mut factory = TxFactory::new();
    let mut storage = storage_for(2);
    let grandparent_tx = factory.tx_with(10_000, 1, 0);
    let grandparent = insert(&mut storage, &grandparent_tx, vec![]);
    let parent_tx = factory.tx_with(10_000, 1, 0);
    let parent = insert(
        &mut storage,
        &parent_tx,
        vec![first_output(&grandparent_tx)],
    );

    let child = factory.tx(1_000_000);
    let (result, evicted) =
        storage.insert_with_evicted_ids(child, vec![first_output(&parent_tx)], None);
    assert_eq!(
        result,
        Err(ExactTipRejectionError::BelowEvictionCost.into())
    );
    assert!(evicted.is_empty());
    assert_eq!(ids(&storage), [grandparent, parent].into());
}

/// A transaction that pays less than its conventional fee weighs 40,000 more: of a low and a
/// full payer, both of cost 10,000, the low one leaves in 5 of 6 cases, not in 1 of 2. The bound
/// lies eight standard deviations from either.
#[test]
fn sync_guard_zip401_a_low_fee_weighs_more() {
    const ROUNDS: usize = 600;

    let _init_guard = zakura_test::init();
    let mut factory = TxFactory::new();
    let (low, full, newcomer) = (factory.tx(1), factory.tx(1_000_000), factory.tx(1_000_000));
    assert!(!low.pays_conventional_fee() && full.pays_conventional_fee());
    assert_eq!((low.cost(), full.cost()), (10_000, 10_000));
    let low_left = (0..ROUNDS)
        .filter(|_| {
            let mut storage = storage_for(2);
            let low = insert(&mut storage, &low, vec![]);
            insert(&mut storage, &full, vec![]);
            let (_, evicted) = storage.insert_with_evicted_ids(newcomer.clone(), vec![], None);
            assert_eq!(evicted.len(), 1);
            evicted.contains(&low)
        })
        .count();
    assert!(low_left > ROUNDS * 2 / 3, "{low_left} of {ROUNDS}");
}

/// Ycash: a chain of 100 unconfirmed transactions is accepted and the 101st is refused, as on
/// ycashd (`DEFAULT_ANCESTOR_LIMIT` 100, `CalculateMemPoolAncestors`).
#[test]
fn ycash_chain_limit_matches_ycashd() {
    let _init_guard = zakura_test::init();
    assert_eq!(YCASHD_ANCESTOR_LIMIT, 100);
    assert_eq!(MAX_MEMPOOL_ANCESTORS + 1, YCASHD_ANCESTOR_LIMIT);

    let mut factory = TxFactory::new();
    let mut storage = storage_for(1_000);

    let mut tail: Option<VerifiedUnminedTx> = None;
    for _ in 0..YCASHD_ANCESTOR_LIMIT {
        let tx = factory.tx_with(10_000, 1, 0);
        let spent = tail.iter().map(first_output).collect();
        insert(&mut storage, &tx, spent);
        tail = Some(tx);
    }
    let tail = tail.expect("the chain is not empty");
    assert_eq!(storage.transaction_count(), YCASHD_ANCESTOR_LIMIT);
    storage.verified.assert_dependency_groups_are_bounded();
    let before = ids(&storage);

    let past_limit = factory.tx_with(10_000, 1, 0);
    assert_eq!(
        storage.insert(past_limit, vec![first_output(&tail)], None),
        Err(SameEffectsTipRejectionError::TooManyAncestors.into())
    );
    assert_eq!(ids(&storage), before);
}

/// Returns a transparent-only transaction with `outputs` outputs, far smaller than a
/// [`TxFactory`] one, so that a thousand of them stay under ycashd's size limits. `nonce`
/// makes its hash unique.
fn small_tx(nonce: u32, outputs: usize) -> VerifiedUnminedTx {
    let output = || {
        transparent::Output::new(
            Amount::try_from(100_000).expect("valid test amount"),
            transparent::Script::new(
                &[&[0x76, 0xa9, 0x14][..], &[0x22; 20], &[0x88, 0xac]].concat(),
            ),
        )
    };
    let tx = Transaction::V4 {
        inputs: Vec::new(),
        outputs: (0..outputs).map(|_| output()).collect(),
        lock_time: LockTime::unlocked(),
        expiry_height: Height(1_000_000 + nonce),
        joinsplit_data: None,
        sapling_shielded_data: None,
        yugen: None,
    };
    VerifiedUnminedTx::new(
        UnminedTx::from(tx),
        Amount::try_from(1_000_000).expect("valid test fee"),
        0,
        0,
        Arc::new(vec![]),
    )
    .expect("test transaction pays the conventional fee")
}

/// Ycash: a parent with 999 unconfirmed children is accepted and a 1000th child is refused, as
/// on ycashd (`DEFAULT_DESCENDANT_LIMIT` 1000 counts the parent itself).
#[test]
fn ycash_descendant_limit_matches_ycashd() {
    let _init_guard = zakura_test::init();
    assert_eq!(YCASHD_DESCENDANT_LIMIT, 1000);

    let mut storage = storage_for(2_000);

    let parent = small_tx(0, YCASHD_DESCENDANT_LIMIT);
    insert(&mut storage, &parent, vec![]);
    let parent_id = parent.transaction.id().mined_id();
    let child = |index: usize| {
        let nonce = u32::try_from(index + 1).expect("the index is small");
        small_tx(nonce, 1)
    };
    for index in 0..YCASHD_DESCENDANT_LIMIT - 1 {
        insert(
            &mut storage,
            &child(index),
            vec![OutPoint::from_usize(parent_id, index)],
        );
    }
    assert_eq!(storage.transaction_count(), YCASHD_DESCENDANT_LIMIT);
    storage.verified.assert_dependency_groups_are_bounded();
    let before = ids(&storage);

    let last = YCASHD_DESCENDANT_LIMIT - 1;
    assert_eq!(
        storage.insert(
            child(last),
            vec![OutPoint::from_usize(parent_id, last)],
            None
        ),
        Err(SameEffectsTipRejectionError::TooManyDescendants.into())
    );
    assert_eq!(ids(&storage), before);
}

/// Returns a transaction with one output whose serialized size is exactly `size` bytes, from a
/// reference padding large enough that the proof's length prefix does not change.
fn tx_of_size(factory: &mut TxFactory, size: usize) -> VerifiedUnminedTx {
    const REFERENCE_PADDING: usize = 100_000;
    let reference = factory
        .tx_with(10_000, 1, REFERENCE_PADDING)
        .transaction
        .size();
    let tx = factory.tx_with(10_000, 1, REFERENCE_PADDING + size - reference);
    assert_eq!(tx.transaction.size(), size);
    tx
}

/// Ycash: a child that brings its ancestors' total to ycashd's `DEFAULT_ANCESTOR_SIZE_LIMIT`
/// (1800 kB) is accepted; one byte more is refused.
#[test]
fn ycash_ancestor_size_limit_matches_ycashd() {
    let _init_guard = zakura_test::init();
    assert_eq!(YCASHD_ANCESTOR_SIZE_LIMIT, 1_800_000);

    let mut factory = TxFactory::new();
    let mut storage = storage_for(1_000);

    let parent = tx_of_size(&mut factory, 1_000_000);
    insert(&mut storage, &parent, vec![]);
    let child_size = YCASHD_ANCESTOR_SIZE_LIMIT - parent.transaction.size();

    let too_large = tx_of_size(&mut factory, child_size + 1);
    assert_eq!(
        storage.insert(too_large, vec![first_output(&parent)], None),
        Err(SameEffectsTipRejectionError::AncestorsTooLarge.into())
    );

    let at_limit = tx_of_size(&mut factory, child_size);
    insert(&mut storage, &at_limit, vec![first_output(&parent)]);
    assert_eq!(storage.transaction_count(), 2);
}

/// Ycash: children that bring a parent and its descendants to ycashd's
/// `DEFAULT_DESCENDANT_SIZE_LIMIT` (5000 kB) are accepted; one byte more is refused.
#[test]
fn ycash_descendant_size_limit_matches_ycashd() {
    let _init_guard = zakura_test::init();
    assert_eq!(YCASHD_DESCENDANT_SIZE_LIMIT, 5_000_000);

    let mut factory = TxFactory::new();
    let mut storage = storage_for(2_000);

    // Each child is under the ancestor size limit, so only the descendant size limit applies.
    let parent = factory.tx_with(10_000, 5, 0);
    insert(&mut storage, &parent, vec![]);
    let parent_id = parent.transaction.id().mined_id();
    let mut total = parent.transaction.size();
    for index in 0..3 {
        let child = tx_of_size(&mut factory, 1_500_000);
        total += child.transaction.size();
        insert(
            &mut storage,
            &child,
            vec![OutPoint::from_usize(parent_id, index)],
        );
    }
    let last_size = YCASHD_DESCENDANT_SIZE_LIMIT - total;

    let too_large = tx_of_size(&mut factory, last_size + 1);
    assert_eq!(
        storage.insert(too_large, vec![OutPoint::from_usize(parent_id, 3)], None),
        Err(SameEffectsTipRejectionError::DescendantsTooLarge.into())
    );

    let at_limit = tx_of_size(&mut factory, last_size);
    insert(
        &mut storage,
        &at_limit,
        vec![OutPoint::from_usize(parent_id, 3)],
    );
    assert_eq!(storage.transaction_count(), 5);
}

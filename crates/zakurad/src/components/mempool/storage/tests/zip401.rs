//! kogany S5: ycashd's ZIP-401 random eviction (`src/mempool_limit.cpp`), the Ycash build's.

use std::collections::HashSet;

use zakura_chain::{
    transaction::{UnminedTxId, VerifiedUnminedTx, MEMPOOL_TRANSACTION_COST_THRESHOLD},
    transparent::OutPoint,
};

use crate::components::mempool::storage::{
    config, fixtures::TxFactory, verified_set::MAX_MEMPOOL_PACKAGE_TRANSACTIONS,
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
    const YCASHD_ANCESTOR_LIMIT: usize = 100;
    let _init_guard = zakura_test::init();
    assert_eq!(MAX_MEMPOOL_PACKAGE_TRANSACTIONS, YCASHD_ANCESTOR_LIMIT);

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

//! Fixed-vector tests for the finalized transparent address balance writer.
//!
//! Regression coverage for the credit-before-debit overflow panic: applying a
//! same-address transparent self-spend chain in one block used to push the
//! intermediate address balance above `MAX_MONEY` and panic the writer, even
//! though the final consensus balance was valid.
//!
//! This test drives `DiskWriteBatch::prepare_transparent_transaction_batch`
//! (the writer's public entry point, whose signature is unchanged by the fix)
//! so the same source compiles against both the buggy and the fixed revision:
//! it panics on the buggy revision and passes on the fixed one.

use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
};

use zakura_chain::{
    amount::{Amount, NonNegative, MAX_MONEY},
    block::{self, Block, Height},
    parameters::{Network, NetworkKind},
    serialization::ZcashDeserializeInto,
    transaction::{self, LockTime, Transaction},
    transparent::{
        self, new_ordered_outputs_with_height, Address, Input, OutPoint, Output, Script,
    },
};

use crate::{
    constants::{state_database_format_version_in_code, STATE_DATABASE_KIND},
    request::{FinalizedBlock, SemanticallyVerifiedBlock, Treestate},
    service::finalized_state::{
        disk_db::DiskWriteBatch,
        disk_format::transparent::{
            AddressBalanceLocation, AddressBalanceLocationUpdates, OutputLocation,
        },
        ZakuraDb, STATE_COLUMN_FAMILIES_IN_CODE,
    },
    CheckpointVerifiedBlock, Config,
};

fn new_ephemeral_zakura_db(network: &Network) -> ZakuraDb {
    ZakuraDb::new(
        &Config::ephemeral(),
        STATE_DATABASE_KIND,
        &state_database_format_version_in_code(),
        network,
        // The raw database accesses in this test create invalid database formats.
        true,
        STATE_COLUMN_FAMILIES_IN_CODE
            .iter()
            .map(ToString::to_string),
        false,
    )
    .expect("opening an ephemeral database should succeed")
}

/// Cross-version regression test for the credit-before-debit overflow panic.
///
/// Builds a synthetic block whose two transactions form a same-address self-spend
/// chain that re-creates an existing `MAX_MONEY / 2` UTXO twice, and drives it
/// through [`DiskWriteBatch::prepare_transparent_transaction_batch`].
///
/// - On the **buggy** revision the writer credits both new outputs before debiting
///   the matching spends, so the intermediate balance reaches `1.5 * MAX_MONEY`
///   and panics with `"balance overflow already checked"`.
/// - On the **fixed** revision the writer processes each transaction in block order
///   (debit-then-credit), so the per-address running balance stays in
///   `[0, MAX_MONEY]` and the final on-disk balance equals the original
///   `MAX_MONEY / 2`.
#[test]
fn intra_block_self_spend_chain_in_finalized_state() {
    let _init_guard = zakura_test::init();

    let network = Network::Mainnet;
    let height = Height(1);
    let address = Address::from_script_hash(NetworkKind::Mainnet, [0x42; 20]);
    let value = Amount::<NonNegative>::try_from(MAX_MONEY / 2)
        .expect("MAX_MONEY / 2 fits in Amount<NonNegative>");

    // T0 spends a pre-existing on-chain UTXO of value V to address A and re-creates V to A.
    let existing_outpoint = OutPoint {
        hash: transaction::Hash([0x00; 32]),
        index: 0,
    };
    let t0 = Arc::new(Transaction::V1 {
        inputs: vec![Input::PrevOut {
            outpoint: existing_outpoint,
            unlock_script: Script::new(&[]),
            sequence: 0xffff_ffff,
        }],
        outputs: vec![Output::new(value, address.script())],
        lock_time: LockTime::unlocked(),
    });
    let t0_hash = t0.hash();

    // T1 spends T0's output and creates V back to A.
    let t0_output_outpoint = OutPoint {
        hash: t0_hash,
        index: 0,
    };
    let t1 = Arc::new(Transaction::V1 {
        inputs: vec![Input::PrevOut {
            outpoint: t0_output_outpoint,
            unlock_script: Script::new(&[]),
            sequence: 0xffff_ffff,
        }],
        outputs: vec![Output::new(value, address.script())],
        lock_time: LockTime::unlocked(),
    });

    // Synthetic block. The header is a dummy from zakura-test (round-tripped); the writer
    // doesn't validate the header — only the transactions and the block height matter.
    let header: block::Header = zakura_test::vectors::DUMMY_HEADER
        .as_slice()
        .zcash_deserialize_into()
        .expect("DUMMY_HEADER deserializes");
    let block = Arc::new(Block {
        header: Arc::new(header),
        transactions: vec![t0.clone(), t1.clone()],
        yugen_proofs: Default::default(),
    });
    let transaction_hashes: Arc<[_]> = block.transactions.iter().map(|tx| tx.hash()).collect();
    let new_outputs = new_ordered_outputs_with_height(&block, height, &transaction_hashes);

    let semantically_verified = SemanticallyVerifiedBlock {
        block: block.clone().into(),
        hash: block::Hash([0x00; 32]),
        height,
        new_outputs: Arc::new(new_outputs),
        transaction_hashes,
        deferred_pool_balance_change: None,
        origin: crate::BlockOrigin::Network,
        auth_data_root: None,
        receipt_order: None,
        #[cfg(feature = "yugen")]
        yugen_leaf_proofs: Default::default(),
    };
    let finalized = FinalizedBlock::from_checkpoint_verified(
        CheckpointVerifiedBlock(semantically_verified),
        Treestate::default(),
    );

    // Inputs to `prepare_transparent_transaction_batch`, prepared the way `write_block` does.
    let existing_output_location = OutputLocation::from_usize(Height(0), 0, 0);
    let t0_output_location = OutputLocation::from_usize(height, 0, 0);
    let t1_output_location = OutputLocation::from_usize(height, 1, 0);

    let make_utxo =
        |h: Height| transparent::Utxo::new(Output::new(value, address.script()), h, false);
    let existing_utxo = make_utxo(Height(0));
    let t0_output_utxo = make_utxo(height);
    let t1_output_utxo = make_utxo(height);

    let new_outputs_by_out_loc: BTreeMap<OutputLocation, transparent::Utxo> = BTreeMap::from([
        (t0_output_location, t0_output_utxo.clone()),
        (t1_output_location, t1_output_utxo),
    ]);
    let spent_utxos_by_outpoint: HashMap<OutPoint, transparent::Utxo> = HashMap::from([
        (existing_outpoint, existing_utxo.clone()),
        (t0_output_outpoint, t0_output_utxo.clone()),
    ]);
    let spent_utxos_by_out_loc: BTreeMap<OutputLocation, transparent::Utxo> = BTreeMap::from([
        (existing_output_location, existing_utxo),
        (t0_output_location, t0_output_utxo),
    ]);

    // Pre-populate `address_balances` with A's pre-block on-chain balance, the way
    // `block.rs` does via `read_addr_locs`.
    let mut existing_abl = AddressBalanceLocation::new(existing_output_location);
    *existing_abl.balance_mut() = value;
    *existing_abl.received_mut() = u64::from(value);
    let address_balances =
        AddressBalanceLocationUpdates::Insert(HashMap::from([(address, existing_abl)]));

    let zakura_db = new_ephemeral_zakura_db(&network);
    let mut batch = DiskWriteBatch::new();

    // On the buggy revision this call panics with "balance overflow already checked" during
    // the credit-first batch (intermediate balance reaches 1.5 * MAX_MONEY). On the fixed
    // revision it completes cleanly.
    batch.prepare_transparent_transaction_batch(
        &zakura_db,
        &network,
        &finalized,
        &new_outputs_by_out_loc,
        &spent_utxos_by_outpoint,
        &spent_utxos_by_out_loc,
        #[cfg(feature = "indexer")]
        &HashMap::from([
            (existing_outpoint, existing_output_location),
            (t0_output_outpoint, t0_output_location),
        ]),
        address_balances,
        false,
    );

    // Write the batch and confirm the final on-disk balance matches the consensus value
    // (existing V − 2*V debits + 2*V credits = V).
    zakura_db
        .write_batch(batch)
        .expect("ephemeral db accepts the batch");

    let (balance, received) = zakura_db
        .address_balance(&address)
        .expect("indexed databases answer address balance queries")
        .expect("address balance is present after writing the batch");
    assert_eq!(balance, value, "final balance equals the existing balance");
    assert_eq!(
        received,
        u64::from(value).saturating_mul(3),
        "received counts the existing V plus two intra-block credits of V",
    );
}

/// The finalized writer's balance pass takes an applied bundle's coin moves: its deposit spends
/// a coin of an indexed address and its record output pays an address the state has never seen
/// (the checkpoint-sync panic "address must be in address_balances after the balance update
/// pass" at the first block with a bundle).
#[cfg(feature = "yugen")]
#[test]
fn applied_bundle_coins_in_finalized_balance_pass() {
    use crate::service::finalized_state::zakura_db::yugen::{BlockTransition, BundleCoins};

    let _init_guard = zakura_test::init();

    let network = Network::Mainnet;
    let height = Height(1);
    let depositor = Address::from_script_hash(NetworkKind::Mainnet, [0x42; 20]);
    let recipient = Address::from_script_hash(NetworkKind::Mainnet, [0x43; 20]);
    let coin = Amount::<NonNegative>::try_from(5_000).expect("valid amount");
    let deposit = Amount::<NonNegative>::try_from(2_000).expect("valid amount");
    let withdrawal = Amount::<NonNegative>::try_from(700).expect("valid amount");

    // The bundle transaction itself moves no transparent coins.
    let bundle_tx = Arc::new(Transaction::V1 {
        inputs: vec![],
        outputs: vec![],
        lock_time: LockTime::unlocked(),
    });
    let bundle_txid = bundle_tx.hash();
    let header: block::Header = zakura_test::vectors::DUMMY_HEADER
        .as_slice()
        .zcash_deserialize_into()
        .expect("DUMMY_HEADER deserializes");
    let block = Arc::new(Block {
        header: Arc::new(header),
        transactions: vec![bundle_tx],
        yugen_proofs: Default::default(),
    });
    let transaction_hashes: Arc<[_]> = block.transactions.iter().map(|tx| tx.hash()).collect();

    let existing_outpoint = OutPoint {
        hash: transaction::Hash([0x00; 32]),
        index: 0,
    };
    let existing_location = OutputLocation::from_usize(Height(0), 0, 0);
    let existing_utxo =
        transparent::Utxo::new(Output::new(deposit, depositor.script()), Height(0), false);
    let record_outpoint = OutPoint {
        hash: bundle_txid,
        index: 0,
    };
    let record_location = OutputLocation::from_usize(height, 0, 0);
    let record_utxo =
        transparent::OrderedUtxo::new(Output::new(withdrawal, recipient.script()), height, 0);

    let semantically_verified = SemanticallyVerifiedBlock {
        block: block.clone().into(),
        hash: block::Hash([0x00; 32]),
        height,
        new_outputs: Arc::new(HashMap::from([(record_outpoint, record_utxo.clone())])),
        transaction_hashes,
        deferred_pool_balance_change: None,
        auth_data_root: None,
        receipt_order: None,
        origin: crate::BlockOrigin::Network,
        yugen_leaf_proofs: Default::default(),
    };
    let mut finalized = FinalizedBlock::from_checkpoint_verified(
        CheckpointVerifiedBlock(semantically_verified),
        Treestate::default(),
    );
    finalized.yugen = Some(Arc::new(BlockTransition {
        yugen: None,
        bundles: vec![BundleCoins {
            txid: bundle_txid,
            tx_index: 0,
            applied: vec![true, true],
            anchor_heights: vec![],
            created: vec![(record_outpoint, record_utxo.clone())],
            spent: vec![(
                existing_outpoint,
                transparent::OrderedUtxo::new(existing_utxo.output.clone(), Height(0), 0),
                vec![],
            )],
            skipped_fees: 0,
            transparent_delta: i64::from(withdrawal) - i64::from(deposit),
        }],
        skipped: vec![],
    }));

    let new_outputs_by_out_loc = BTreeMap::from([(record_location, record_utxo.utxo)]);
    let spent_utxos_by_outpoint = HashMap::from([(existing_outpoint, existing_utxo.clone())]);
    let spent_utxos_by_out_loc = BTreeMap::from([(existing_location, existing_utxo)]);

    // As `write_block` reads it: the depositor is indexed, the recipient is new.
    let mut depositor_abl = AddressBalanceLocation::new(existing_location);
    *depositor_abl.balance_mut() = coin;
    *depositor_abl.received_mut() = u64::from(coin);
    let address_balances =
        AddressBalanceLocationUpdates::Insert(HashMap::from([(depositor, depositor_abl)]));

    let zakura_db = new_ephemeral_zakura_db(&network);
    let mut batch = DiskWriteBatch::new();
    batch.prepare_transparent_transaction_batch(
        &zakura_db,
        &network,
        &finalized,
        &new_outputs_by_out_loc,
        &spent_utxos_by_outpoint,
        &spent_utxos_by_out_loc,
        #[cfg(feature = "indexer")]
        &HashMap::new(),
        address_balances,
        false,
    );
    zakura_db
        .write_batch(batch)
        .expect("ephemeral db accepts the batch");

    let balance = |address| {
        zakura_db
            .address_balance(address)
            .expect("indexed databases answer address balance queries")
            .expect("address balance is present after writing the batch")
    };
    assert_eq!(
        balance(&depositor),
        ((coin - deposit).expect("no underflow"), u64::from(coin)),
        "the deposit's spend is debited",
    );
    assert_eq!(
        balance(&recipient),
        (withdrawal, u64::from(withdrawal)),
        "the record output is credited",
    );
}

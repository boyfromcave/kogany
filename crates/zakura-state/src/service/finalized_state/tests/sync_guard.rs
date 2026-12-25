//! Guards for decisions an upstream sync must not change (`qa/UPSTREAM_DECISIONS.md`), in the
//! finalized state.
//!
//! Copyright (c) 2026 The Ycash developers. Distributed under the MIT software license.

use semver::Version;

use crate::{
    constants::state_database_format_version_in_code,
    service::finalized_state::disk_format::upgrade::format_upgrades,
};

/// Format 30.8.0 keeps existing state directories and the published snapshots valid, in both
/// directions between releases.
#[test]
fn sync_guard_the_state_format_and_its_steps() {
    let steps: Vec<_> = format_upgrades(None)
        .map(|upgrade| upgrade.version().to_string())
        .collect();
    let mut expected = vec![
        "27.0.0", "27.1.0", "27.2.0", "27.3.0", "28.0.0", "28.0.1", "28.0.2", "28.1.3", "28.1.4",
        "28.1.5", "29.0.0", "29.1.0", "30.0.0", "30.1.0", "30.2.0", "30.3.0",
    ];
    let mut version = Version::new(30, 3, 0);
    if cfg!(feature = "yugen") {
        expected.extend(["30.4.0", "30.8.0"]);
        version = Version::new(30, 8, 0);
    }
    assert_eq!(state_database_format_version_in_code(), version);
    assert_eq!(steps, expected);
}

/// A JoinSplit adds its commitments to the Sprout tree and the new root to the anchors, on the
/// checkpoint path, on the contextual path, and at finalization. Later Sprout spends need the root.
#[test]
fn sync_guard_the_sprout_tree_grows_with_every_joinsplit() {
    use std::sync::Arc;

    use zakura_chain::{
        amount::Amount,
        block::Block,
        primitives::Groth16Proof,
        serialization::ZcashDeserializeInto,
        sprout::{tree::NoteCommitmentTree, JoinSplit, NoteCommitment},
        transaction::{JoinSplitData, LockTime, Transaction},
    };

    use crate::{
        arbitrary::Prepare,
        service::write::validate_and_commit_non_finalized,
        tests::setup::{new_state_with_mainnet_genesis, transaction_v4_from_coinbase},
        CheckpointVerifiedBlock,
    };

    let _init_guard = zakura_test::init();
    let doc: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testdata/sprout/joinsplit_spend.json"
    )))
    .expect("the fixture is JSON");
    // Adds a JoinSplit that moves `into` zatoshis into Sprout or `out_of` out of it, with its own
    // commitments and nullifiers. The state verifies no proof.
    let with_joinsplit = |mut block: Block,
                          seed: u8,
                          (into, out_of): (i64, i64)|
     -> (Arc<Block>, [NoteCommitment; 2]) {
        let mut joinsplit: JoinSplit<Groth16Proof> =
            hex::decode(doc["joinSplit"].as_str().expect("a string"))
                .expect("hex")
                .zcash_deserialize_into()
                .expect("the JoinSplit parses");
        joinsplit.vpub_old = Amount::try_from(into).expect("an amount");
        joinsplit.vpub_new = Amount::try_from(out_of).expect("an amount");
        joinsplit.anchor = NoteCommitmentTree::default().root();
        joinsplit.nullifiers = [[seed; 32].into(), [seed + 1; 32].into()];
        joinsplit.commitments = [[seed + 2; 32].into(), [seed + 3; 32].into()];
        let commitments = joinsplit.commitments;
        block.transactions[0] = transaction_v4_from_coinbase(&block.transactions[0]).into();
        block.transactions.push(Arc::new(Transaction::V4 {
            inputs: vec![],
            outputs: vec![],
            lock_time: LockTime::unlocked(),
            expiry_height: zakura_chain::block::Height(0),
            joinsplit_data: Some(Box::new(JoinSplitData {
                first: joinsplit,
                rest: vec![],
                pub_key: [0; 32].into(),
                sig: [0; 64].into(),
            })),
            sapling_shielded_data: None,
            yugen: None,
        }));
        (Arc::new(block), commitments)
    };
    let block = |bytes: &[u8]| -> Block { bytes.zcash_deserialize_into().expect("a block") };

    let (mut finalized, mut non_finalized, _genesis) = new_state_with_mainnet_genesis();
    let mut expected = NoteCommitmentTree::default();
    assert_eq!(
        finalized.sprout_tree_for_tip().expect("a tree").root(),
        expected.root()
    );

    // The checkpoint path.
    let (block1, commitments) = with_joinsplit(
        block(&zakura_test::vectors::BLOCK_MAINNET_1_BYTES),
        0x10,
        (1_000_000, 0),
    );
    for commitment in commitments {
        expected.append(commitment).expect("the tree has room");
    }
    finalized
        .commit_finalized_direct(
            CheckpointVerifiedBlock::from(block1.clone()).into(),
            None,
            None,
            "sync_guard",
        )
        .expect("the block commits");
    assert_eq!(
        finalized.sprout_tree_for_tip().expect("a tree").root(),
        expected.root()
    );
    assert!(finalized.sprout_tree_by_anchor(&expected.root()).is_some());

    // The contextual path.
    let mut second = block(&zakura_test::vectors::BLOCK_MAINNET_2_BYTES);
    Arc::make_mut(&mut second.header).previous_block_hash = block1.hash();
    let (block2, commitments) = with_joinsplit(second, 0x20, (0, 1_000_000));
    for commitment in commitments {
        expected.append(commitment).expect("the tree has room");
    }
    validate_and_commit_non_finalized(&finalized.db, &mut non_finalized, block2.prepare())
        .expect("the block is contextually valid");
    let chain = non_finalized.best_chain().expect("a chain").clone();
    let height = chain.non_finalized_tip_height();
    assert_eq!(
        chain.sprout_tree(height.into()).expect("a tree").root(),
        expected.root()
    );
    assert!(chain.sprout_anchors.contains(&expected.root()));

    // Its finalization.
    finalized
        .commit_finalized_direct(non_finalized.finalize(), None, None, "sync_guard")
        .expect("the block is finalized");
    assert_eq!(
        finalized.sprout_tree_for_tip().expect("a tree").root(),
        expected.root()
    );
    assert!(finalized.sprout_tree_by_anchor(&expected.root()).is_some());
}

/// A checkpoint fixes a block's hash, which does not cover its Yugen proofs, so blocks with proofs
/// are verified in full.
#[cfg(feature = "yugen")]
#[test]
fn sync_guard_no_checkpoint_reaches_the_yugen_height() {
    use zakura_chain::parameters::Network;

    let networks = [
        Network::Mainnet,
        Network::new_default_testnet(),
        Network::new_ycash_testnet_slow(),
        Network::new_ycash_testnet_legacy(),
    ];
    let mut checked = 0;
    for network in networks {
        let Some(yugen) = network.yugen_activation_height() else {
            continue;
        };
        let last = network.checkpoint_list().max_height();
        assert!(
            last < yugen,
            "{network}: checkpoint {last:?}, Yugen {yugen:?}"
        );
        checked += 1;
    }
    assert!(checked > 0, "no network schedules Yugen");
}

#[cfg(feature = "yugen")]
#[allow(dead_code)]
#[path = "../../../../../zakura-rpc/src/methods/tests/sync_guard/yugen_chain.rs"]
pub(in crate::service::finalized_state) mod yugen_chain;

#[cfg(feature = "yugen")]
mod commit;

/// The `bundle-records` vector's bundle, anchored at the activation block, with `coins` as its
/// deposit's.
#[cfg(feature = "yugen")]
fn bundle_over(
    db: &crate::service::finalized_state::ZakuraDb,
    coins: [zakura_chain::transparent::OutPoint; 2],
) -> zakura_chain::transaction::Transaction {
    use kogany_yugen::{bundle, state::registry_root, yugen_ref::bundle::Outpoint};
    use zakura_chain::{
        block::Height, serialization::ZcashDeserializeInto, transaction::Transaction,
    };

    let vectors: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testdata/yugen/yv/transactions.json"
    )))
    .expect("the vectors are JSON");
    let encoding = vectors["transactions"]
        .as_array()
        .expect("transactions")
        .iter()
        .find(|tx| tx["name"] == "bundle-records")
        .expect("the vector exists")["encoding"]
        .as_str()
        .expect("a string");
    let mut tx: Transaction = hex::decode(encoding)
        .expect("hex")
        .zcash_deserialize_into()
        .expect("a transaction");
    let Transaction::V4 {
        yugen: Some(field), ..
    } = &mut tx
    else {
        panic!("a Yugen transaction");
    };
    let anchor = Height(yugen_chain::ACTIVATION);
    let record = db.yugen_block_record(anchor).expect("a record");
    let slot = (anchor.0 / 16) as u8;
    let mut vector = bundle::decode(&field.transfer).expect("a bundle");
    vector.anchors.truncate(1);
    vector.anchors[0].slot = slot;
    vector.anchors[0].anchor_root = record.root_after;
    vector.anchors[0].reg_root = registry_root();
    vector.anchors[0].block_hash = record.hash;
    for record in &mut vector.records {
        record.transfer.anchor_slot = slot;
        for (input, coin) in record.vin.iter_mut().zip(coins) {
            input.prevout = Outpoint {
                txid: coin.hash.0,
                index: coin.index,
            };
        }
    }
    field.transfer = vector.encode();
    tx
}

/// A deposit's coins are no transparent inputs, so contextual validation does not resolve them: the
/// finalized writer reads them itself. The expected amounts are those of ycash6's
/// `Yugen.BundleVbRecordsConnect` (the `bundle-records` vector).
#[cfg(feature = "yugen")]
#[test]
fn sync_guard_yugen_a_deposit_is_finalized_through_the_contextual_path() {
    use std::sync::Arc;

    use zakura_chain::{
        amount::Amount,
        block::{Block, Height},
        transaction::{LockTime, Transaction},
        transparent::{self, Address, OutPoint},
    };

    use crate::{
        request::{ContextuallyVerifiedBlock, FinalizableBlock, Treestate},
        service::{check, finalized_state::FinalizedState},
        Config, SemanticallyVerifiedBlock,
    };

    let _init_guard = zakura_test::init();
    let network = yugen_chain::network();
    let depositor = Address::from_pub_key_hash(network.kind(), [0x07; 20]);
    let coin = |value: i64| {
        transparent::Output::new(
            Amount::try_from(value).expect("an amount"),
            depositor.script(),
        )
    };

    // The vector's deposit takes two coins worth 4,000,000. Block 3 creates them.
    let (deposit_coins, created) = ([3_999_000, 1_000], [500_000, 400_000]);
    let funding = Arc::new(Transaction::V4 {
        inputs: vec![],
        outputs: deposit_coins.map(coin).to_vec(),
        lock_time: LockTime::unlocked(),
        expiry_height: Height(0),
        joinsplit_data: None,
        sapling_shielded_data: None,
        yugen: None,
    });
    let coins = [0, 1].map(|index| OutPoint {
        hash: funding.hash(),
        index,
    });

    let mut chain = yugen_chain::Chain::new();
    chain.extend_to(2);
    chain.push(vec![funding], Default::default());
    chain.extend_to(yugen_chain::ACTIVATION);
    let mut state = FinalizedState::new(&Config::ephemeral(), &network).expect("the state opens");
    for block in &chain.blocks {
        state
            .commit_finalized_direct(block.clone().into(), None, None, "sync_guard")
            .expect("the block commits");
    }

    let tx = bundle_over(&state.db, coins);
    let bundle_txid = tx.hash();

    // The rest of the block is contextually valid: the coins its inputs spend are resolved
    // as `NonFinalizedState` resolves them.
    let balance = |state: &FinalizedState| {
        state
            .db
            .address_balance(&depositor)
            .expect("an indexed state")
    };
    let pool =
        |state: &FinalizedState| i64::from(state.db.finalized_value_pool().transparent_amount());
    let sum = |amounts: [i64; 2]| amounts.iter().sum::<i64>();
    assert_eq!(
        balance(&state).map(|(balance, _)| i64::from(balance)),
        Some(sum(deposit_coins))
    );
    let pool_before = pool(&state);
    let yugen_before = state.db.yugen_tip().expect("a Yugen tip").balance;

    let block: Arc<Block> = chain.push(vec![Arc::new(tx)], Default::default());
    let coinbase_value = i64::from(block.transactions[0].outputs()[0].value);
    let block = SemanticallyVerifiedBlock::from(block);
    let spent = check::utxo::transparent_spend(&block, None, &state.db)
        .expect("the block's inputs are unspent");
    let contextual = ContextuallyVerifiedBlock::with_block_and_spent_utxos(&network, block, spent)
        .expect("the value balance is valid");
    let treestate = Treestate {
        note_commitment_trees: state.db.note_commitment_trees_for_tip().expect("trees"),
        history_tree: Arc::new(chain.history.clone()),
    };
    state
        .commit_finalized_direct(
            FinalizableBlock::new(contextual, treestate),
            None,
            None,
            "sync_guard",
        )
        .expect("the block with the deposit commits");

    // The coins are gone, and the record outputs are coins of the bundle's transaction.
    for coin in &coins {
        assert_eq!(state.db.utxo(coin), None);
    }
    for (index, value) in (0..).zip(created) {
        let utxo = state
            .db
            .utxo(&OutPoint {
                hash: bundle_txid,
                index,
            })
            .expect("a record output");
        assert_eq!(i64::from(utxo.utxo.output.value), value);
    }
    let (left, received) = balance(&state).expect("the address stays in the index");
    assert_eq!((i64::from(left), received), (0, 4_000_000));
    assert_eq!(
        pool(&state) - pool_before,
        coinbase_value + sum(created) - sum(deposit_coins)
    );
    // Three transfers pay 100,000 each.
    assert_eq!(
        state.db.yugen_tip().expect("a Yugen tip").balance - yugen_before,
        sum(deposit_coins) - sum(created) - 3 * 100_000
    );
}

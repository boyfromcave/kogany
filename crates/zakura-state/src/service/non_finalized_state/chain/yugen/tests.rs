//! Package Y6 acceptance (plan §4 Y6): the pool state computed through the non-finalized
//! [`Chain`] and through the finalized write path (`prepare_yugen_batch`) agrees after every
//! block; the frontier's root equals `yugen_ref::tree::Tree::root()` over the stored
//! commitments; a reorganisation across activation and a restart give the same state; the
//! offline pruning floor holds. The blocks are synthetic: ycash6's shared leaf vectors
//! (`testdata/yugen/yv/transactions.json`, unmodified on disk) with fresh nullifiers and
//! commitments written into their transfers.

use std::sync::Arc;

use kogany_yugen::{
    leaf::transparent_delta,
    state::{canary_commitment, PoolTip, YugenBlock},
    yugen_ref::{transfer::Transfer, tree::Tree},
};
use tempfile::TempDir;
use zakura_chain::{
    amount::NonNegative,
    block::{self, Block, Height},
    parameters::{
        testnet::{ConfiguredActivationHeights, RegtestParameters},
        Network,
    },
    serialization::ZcashDeserializeInto,
    transaction::{self, Transaction},
    value_balance::ValueBalance,
};

use crate::{
    config::Config,
    constants::{state_database_format_version_in_code, STATE_DATABASE_KIND},
    request::{CheckpointVerifiedBlock, FinalizedBlock, Treestate},
    service::{
        finalized_state::{
            yugen::{block_transition, TransitionError},
            ZakuraDb, STATE_COLUMN_FAMILIES_IN_CODE,
        },
        non_finalized_state::{chain::RevertPosition, Chain},
    },
    DiskWriteBatch, SemanticallyVerifiedBlock,
};

use super::{ChainYugenView, UpdateWith, YugenDelta};

const ACTIVATION: u32 = 32;

/// ycash6 `yugen_activation.py`'s schedule: Vault at 16, Yugen at 32.
fn network() -> Network {
    Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
        vault: Some(16),
        yugen: Some(ACTIVATION),
        ..Default::default()
    }))
}

fn open_db(network: &Network, dir: &TempDir) -> ZakuraDb {
    ZakuraDb::new(
        &Config {
            cache_dir: dir.path().to_path_buf(),
            ephemeral: false,
            ..Config::default()
        },
        STATE_DATABASE_KIND,
        &state_database_format_version_in_code(),
        network,
        true,
        STATE_COLUMN_FAMILIES_IN_CODE
            .iter()
            .map(ToString::to_string),
        false,
    )
    .expect("the state database opens")
}

fn empty_chain(network: &Network) -> Chain {
    Chain::new(
        network,
        Height(0),
        Default::default(),
        Default::default(),
        Default::default(),
        Default::default(),
        Default::default(),
        ValueBalance::<NonNegative>::zero(),
    )
}

/// A YV leaf (`leaf-deposit` or `leaf-plain`) for a block at `height`, with nullifiers and
/// commitments from `seed`, anchored at the last grid height below `height` (§8.2; package Y7
/// refuses an anchor that does not resolve).
fn leaf(name: &str, seed: u32, height: u32) -> Arc<Transaction> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/yugen/yv/transactions.json");
    let doc: serde_json::Value =
        serde_json::from_slice(&std::fs::read(path).expect("read")).expect("JSON");
    let v = doc["transactions"]
        .as_array()
        .expect("transactions")
        .iter()
        .find(|v| v["name"] == name)
        .expect("the vector exists");
    let mut tx: Transaction = hex::decode(v["encoding"].as_str().expect("hex"))
        .expect("hex")
        .zcash_deserialize_into()
        .expect("the vector deserializes");
    if let Transaction::V4 {
        yugen: Some(field), ..
    } = &mut tx
    {
        let mut t = Transfer::decode(&field.transfer).expect("the vector decodes");
        t.anchor_slot = (((height - 1) / 16) & 0xff) as u8;
        for (i, nf) in t.nf.iter_mut().enumerate() {
            nf[..4].copy_from_slice(&seed.to_le_bytes());
            nf[4] = i as u8;
        }
        for (i, cm) in t.cm.iter_mut().enumerate() {
            cm[..4].copy_from_slice(&seed.to_le_bytes());
            cm[4] = i as u8;
        }
        field.transfer = t.encode();
    }
    Arc::new(tx)
}

fn delta_of(tx: &Transaction) -> i64 {
    let t = Transfer::decode(&tx.yugen().expect("a Yugen leaf").transfer).expect("decodes");
    transparent_delta(&t).expect("in range")
}

fn hash_at(height: u32, fork: u8) -> block::Hash {
    let mut h = [fork; 32];
    h[..4].copy_from_slice(&height.to_le_bytes());
    block::Hash(h)
}

fn block_of(txs: Vec<Arc<Transaction>>) -> Arc<Block> {
    let header: block::Header = zakura_test::vectors::DUMMY_HEADER
        .as_slice()
        .zcash_deserialize_into()
        .expect("DUMMY_HEADER deserializes");
    Arc::new(Block {
        header: Arc::new(header),
        transactions: txs,
        yugen_proofs: Default::default(),
    })
}

/// A deterministic corpus from `from` to `to` (exclusive) on `fork`: 0 – 2 leaves a block
/// above activation (no anchor resolves at the activation block itself), a deposit first, a
/// plain leaf (which takes its fee from `B`) once `B` can pay it.
fn corpus(from: u32, to: u32, fork: u8) -> Vec<(Height, block::Hash, Arc<Block>)> {
    let mut balance = 0i64;
    let mut out = Vec::new();
    for h in from..to {
        let mut txs = Vec::new();
        let n = if h <= ACTIVATION {
            0
        } else {
            (h.wrapping_mul(2_654_435_761) >> 7) % 3
        };
        for k in 0..n {
            let seed = (u32::from(fork) << 24) | (h << 4) | k;
            let deposit = leaf("leaf-deposit", seed, h);
            let plain = leaf("leaf-plain", seed, h);
            let tx = if (h + k) % 2 == 1 && balance >= delta_of(&plain) {
                plain
            } else {
                deposit
            };
            balance -= delta_of(&tx);
            txs.push(tx);
        }
        out.push((Height(h), hash_at(h, fork), block_of(txs)));
    }
    out
}

fn hashes(block: &Block) -> Vec<transaction::Hash> {
    block.transactions.iter().map(|tx| tx.hash()).collect()
}

fn finalized(height: Height, hash: block::Hash, block: &Arc<Block>) -> FinalizedBlock {
    let transaction_hashes: Arc<[_]> = hashes(block).into();
    FinalizedBlock::from_checkpoint_verified(
        CheckpointVerifiedBlock(SemanticallyVerifiedBlock {
            block: block.clone(),
            hash,
            height,
            new_outputs: Default::default(),
            transaction_hashes,
            deferred_pool_balance_change: None,
            auth_data_root: None,
            receipt_order: None,
        }),
        Treestate::default(),
    )
}

/// The block's strict transition on `chain`, pushed onto it.
fn push(
    network: &Network,
    db: &ZakuraDb,
    chain: &mut Chain,
    b: &(Height, block::Hash, Arc<Block>),
) -> YugenDelta {
    let view = ChainYugenView { chain, db };
    let parent = view.tip();
    let parent_root = parent
        .as_ref()
        .and_then(|p| view.block_record(Height(p.height)).map(|r| r.root_after));
    let (yugen, skipped) = block_transition(
        network,
        &view,
        parent.as_ref(),
        parent_root,
        &b.2,
        b.0,
        b.1,
        &hashes(&b.2),
        true,
    )
    .expect("the corpus block is valid");
    assert!(skipped.is_empty());
    let delta = YugenDelta(yugen.map(Arc::new));
    chain.update_chain_tip_with(&delta).expect("pushes");
    delta
}

fn write(db: &ZakuraDb, network: &Network, b: &(Height, block::Hash, Arc<Block>)) {
    let mut batch = DiskWriteBatch::new();
    batch.prepare_yugen_batch(db, network, &finalized(b.0, b.1, &b.2));
    db.write_batch(batch).expect("the Yugen batch writes");
}

/// The tree over the stored commitments, cm* first.
fn stored_tree(db: &ZakuraDb, size: u64) -> Tree {
    let mut t = Tree::new();
    for position in 0..size {
        t.append(
            &db.yugen_commitment(position)
                .expect("every position is stored"),
        );
    }
    assert_eq!(db.yugen_commitment(size), None);
    t
}

fn assert_same(db: &ZakuraDb, yugen: &YugenBlock) {
    let h = Height(yugen.height());
    assert_eq!(db.yugen_tip().as_ref(), Some(&yugen.tip), "tip at {h:?}");
    assert_eq!(
        db.yugen_block_record(h).as_ref(),
        Some(&yugen.record),
        "record at {h:?}"
    );
    assert_eq!(db.yugen_anchor(h), yugen.anchor, "anchor at {h:?}");
    for nf in &yugen.record.nfs_added {
        assert_eq!(db.yugen_nullifier_height(nf), Some(h));
    }
}

#[test]
fn the_finalized_and_non_finalized_paths_agree_on_every_block() {
    let _init_guard = zakura_test::init();
    let network = network();
    let (fin_dir, empty_dir) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let fin = open_db(&network, &fin_dir);
    let empty = open_db(&network, &empty_dir);
    let mut chain = empty_chain(&network);
    let blocks = corpus(ACTIVATION - 3, ACTIVATION + 70, 1);
    let mut leaves = 0;
    for b in &blocks {
        let delta = push(&network, &empty, &mut chain, b);
        write(&fin, &network, b);
        let Some(yugen) = delta.0 else {
            assert!(b.0 .0 < ACTIVATION);
            assert!(!fin.has_yugen_state());
            continue;
        };
        leaves += b.2.transactions.len();
        assert_same(&fin, &yugen);
        // M5-D6: the incremental root is the reference tree's over every stored commitment.
        let tree = stored_tree(&fin, yugen.tip.frontier.size());
        assert_eq!(yugen.record.root_after, tree.root(), "root at {:?}", b.0);
        assert_eq!(yugen.tip.frontier.root(), tree.root());
        assert_eq!(fin.yugen_commitment(0), Some(canary_commitment()));
    }
    assert!(leaves >= 40, "the corpus carries leaves ({leaves})");
    assert_eq!(chain.yugen_state.len(), 70);
    assert_eq!(empty.yugen_tip(), None);
}

#[test]
fn a_reorganisation_across_activation_and_a_restart_give_the_same_state() {
    let _init_guard = zakura_test::init();
    let network = network();
    let (dir, empty_dir) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let empty = open_db(&network, &empty_dir);
    let mut chain = empty_chain(&network);

    // Fork 1 from below activation, popped back to below activation.
    let one = corpus(ACTIVATION - 2, ACTIVATION + 20, 1);
    let deltas: Vec<_> = one
        .iter()
        .map(|b| push(&network, &empty, &mut chain, b))
        .collect();
    for delta in deltas.iter().rev() {
        chain.revert_chain_with(delta, RevertPosition::Tip);
    }
    assert!(chain.yugen_state.is_empty());
    assert_eq!(chain.yugen_state, Default::default());

    // Fork 2 on the emptied chain equals fork 2 on a fresh chain and in the database.
    let two = corpus(ACTIVATION - 2, ACTIVATION + 20, 2);
    let mut fresh = empty_chain(&network);
    {
        let db = open_db(&network, &dir);
        for b in &two {
            let a = push(&network, &empty, &mut chain, b);
            let f = push(&network, &empty, &mut fresh, b);
            assert_eq!(a, f);
            write(&db, &network, b);
        }
        assert_eq!(chain.yugen_state, fresh.yugen_state);
        // A nullifier fork 1 added is no longer spent on the reorganised chain.
        let gone = deltas
            .last()
            .unwrap()
            .0
            .as_ref()
            .unwrap()
            .record
            .nfs_added
            .clone();
        let view = ChainYugenView {
            chain: &chain,
            db: &empty,
        };
        for nf in &gone {
            assert_eq!(
                kogany_yugen::state::PoolRead::nullifier_height(&view, nf),
                None
            );
        }
    }

    // A restart reads the same state.
    let db = open_db(&network, &dir);
    let tip = chain.yugen_state.tip().unwrap();
    assert_same(&db, tip);
    let stored: PoolTip = db.yugen_tip().unwrap();
    assert_eq!(
        stored.frontier.root(),
        stored_tree(&db, stored.frontier.size()).root()
    );
}

#[test]
fn a_spent_nullifier_refuses_the_block_and_the_write_path_skips_it() {
    let _init_guard = zakura_test::init();
    let network = network();
    let (dir, empty_dir) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let db = open_db(&network, &dir);
    let empty = open_db(&network, &empty_dir);
    let mut chain = empty_chain(&network);
    let activation = (Height(ACTIVATION), hash_at(ACTIVATION, 3), block_of(vec![]));
    push(&network, &empty, &mut chain, &activation);
    write(&db, &network, &activation);
    let first = (
        Height(ACTIVATION + 1),
        hash_at(ACTIVATION + 1, 3),
        block_of(vec![leaf("leaf-deposit", 7, ACTIVATION + 1)]),
    );
    push(&network, &empty, &mut chain, &first);
    write(&db, &network, &first);

    // The same nullifiers again, beside a fresh deposit.
    let h = ACTIVATION + 2;
    let again = (
        Height(h),
        hash_at(h, 3),
        block_of(vec![leaf("leaf-deposit", 8, h), leaf("leaf-deposit", 7, h)]),
    );
    let view = ChainYugenView {
        chain: &chain,
        db: &empty,
    };
    let parent = view.tip();
    let strict = block_transition(
        &network,
        &view,
        parent.as_ref(),
        None,
        &again.2,
        again.0,
        again.1,
        &hashes(&again.2),
        true,
    );
    match strict {
        Err(TransitionError::Rejected(txid, reject)) => {
            assert_eq!(txid, again.2.transactions[1].hash());
            assert_eq!(reject.reason, "bad-yugen-nullifier-spent");
            assert_eq!(reject.misbehavior_score(), 100);
        }
        other => panic!("the double spend is refused: {other:?}"),
    }

    // The total write path applies the fresh deposit only.
    write(&db, &network, &again);
    let record = db.yugen_block_record(again.0).unwrap();
    assert_eq!(record.nfs_added.len(), 2);
    assert_eq!(record.cms_added, 2);
}

#[test]
fn pruning_stops_at_the_yugen_activation_height() {
    let _init_guard = zakura_test::init();
    let network = network();
    let dir = TempDir::new().unwrap();
    let db = open_db(&network, &dir);
    let mut batch = DiskWriteBatch::new();
    batch.prepare_prune_batch(&db, Height(1), Height(ACTIVATION + 40));
    db.write_batch(batch).unwrap();
    assert_eq!(db.lowest_retained_height(), Some(Height(ACTIVATION)));
    // Nothing at or above activation is ever pruned: a later range writes nothing.
    let mut batch = DiskWriteBatch::new();
    batch.prepare_prune_batch(&db, Height(ACTIVATION), Height(ACTIVATION + 80));
    db.write_batch(batch).unwrap();
    assert_eq!(db.lowest_retained_height(), Some(Height(ACTIVATION)));
}

/// Package Y7: a leaf whose anchor block is not on the chain refuses the block (ycash6
/// `bad-yugen-anchor`, DoS 100), and the total write path skips it.
#[test]
fn an_anchor_off_the_chain_refuses_the_block() {
    let _init_guard = zakura_test::init();
    let network = network();
    let (dir, empty_dir) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let db = open_db(&network, &dir);
    let empty = open_db(&network, &empty_dir);
    let mut chain = empty_chain(&network);
    let h = ACTIVATION + 1;
    let orphan = (
        Height(h),
        hash_at(h, 4),
        block_of(vec![leaf("leaf-deposit", 9, h)]),
    );
    // The finalized state of an empty database: no record at the anchor height.
    let view = crate::service::finalized_state::yugen::FinalizedYugen(&empty);
    let activation = (Height(ACTIVATION), hash_at(ACTIVATION, 4), block_of(vec![]));
    let parent = block_transition(
        &network,
        &view,
        None,
        None,
        &activation.2,
        activation.0,
        activation.1,
        &[],
        true,
    )
    .expect("the empty activation block applies")
    .0
    .expect("at activation");
    let mut tip = parent.tip.clone();
    tip.height = ACTIVATION;
    let strict = block_transition(
        &network,
        &view,
        Some(&tip),
        Some(parent.record.root_after),
        &orphan.2,
        orphan.0,
        orphan.1,
        &hashes(&orphan.2),
        true,
    );
    match strict {
        Err(TransitionError::Rejected(_, reject)) => {
            assert_eq!(reject.reason, "bad-yugen-anchor");
            assert_eq!(reject.misbehavior_score(), 100);
        }
        other => panic!("the leaf's anchor is not on the chain: {other:?}"),
    }
    // With the activation block on the chain the same leaf applies.
    push(&network, &empty, &mut chain, &activation);
    push(&network, &empty, &mut chain, &orphan);
    write(&db, &network, &activation);
    write(&db, &network, &orphan);
    assert_eq!(db.yugen_block_record(orphan.0).unwrap().cms_added, 2);
}

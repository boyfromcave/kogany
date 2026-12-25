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
    state::{canary_commitment, registry_root, PoolTip, YugenBlock},
    yugen_ref::{bundle::Outpoint, transfer::Transfer, tree::Tree},
};
use tempfile::TempDir;
use zakura_chain::{
    amount::{Amount, NonNegative},
    block::{self, Block, Height},
    parameters::{
        testnet::{ConfiguredActivationHeights, RegtestParameters},
        Network,
    },
    serialization::ZcashDeserializeInto,
    transaction::{self, Transaction},
    transparent,
    value_balance::ValueBalance,
};

use crate::{
    config::Config,
    constants::{state_database_format_version_in_code, STATE_DATABASE_KIND},
    request::{CheckpointVerifiedBlock, FinalizedBlock, Treestate},
    service::{
        finalized_state::{
            yugen::{
                block_transition, zakura_outpoint, BlockTransition, NoCoins, TransitionError,
                YugenCoinsRead,
            },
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
        overwinter: Some(1),
        sapling: Some(1),
        blossom: Some(1),
        heartwood: Some(1),
        canopy: Some(1),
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
            block: block.clone().into(),
            hash,
            height,
            new_outputs: Default::default(),
            transaction_hashes,
            deferred_pool_balance_change: None,
            auth_data_root: None,
            receipt_order: None,
            origin: crate::BlockOrigin::Network,
            yugen_leaf_proofs: crate::request::YugenLeafProofs::Trusted,
        }),
        Treestate::default(),
    )
}

/// Puts `b` with `delta` on `chain`, for what the chain reads from its blocks: the record
/// outputs. `update_chain_tip_with` pushes the rest of the delta.
fn hold_block(
    network: &Network,
    chain: &mut Chain,
    b: &(Height, block::Hash, Arc<Block>),
    delta: &YugenDelta,
) {
    // The value balance needs a coinbase, which `block_of` has not. No one reads this body.
    let body: Arc<Block> = zakura_test::vectors::BLOCK_MAINNET_1_BYTES
        .zcash_deserialize_into()
        .expect("the vector is a block");
    let semantic = SemanticallyVerifiedBlock {
        block: body.into(),
        hash: b.1,
        height: b.0,
        new_outputs: Default::default(),
        transaction_hashes: hashes(&b.2).into(),
        deferred_pool_balance_change: None,
        auth_data_root: None,
        receipt_order: None,
        origin: crate::BlockOrigin::Network,
        yugen_leaf_proofs: crate::request::YugenLeafProofs::Trusted,
    };
    let mut contextual = crate::ContextuallyVerifiedBlock::with_block_and_spent_utxos(
        network,
        semantic,
        Default::default(),
    )
    .expect("the value balance computes");
    contextual.yugen_delta = Arc::new(delta.clone());
    for (index, txid) in hashes(&b.2).into_iter().enumerate() {
        chain
            .tx_loc_by_hash
            .insert(txid, crate::TransactionLocation::from_usize(b.0, index));
    }
    chain.blocks.insert(b.0, Arc::new(contextual));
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
    let BlockTransition { yugen, skipped, .. } = block_transition(
        network,
        &view,
        &NoCoins,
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
    let delta = YugenDelta(yugen.map(Arc::new), Default::default());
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

/// The pool cap schedule on a chain (yugen-spec 0.6.0 §13.3.6; ycash6
/// `yugen_free_movement.py`'s raise): a block's cap is that of its own height, so a leaf
/// deposit past the old cap is refused one block before the raise height and accepted at it; a
/// reorganisation back across the raise height reads the old cap again, and the finalized
/// write path agrees with the chain at the raise.
#[test]
fn the_pool_cap_rises_at_its_height_and_a_reorg_across_it_reads_the_old_cap() {
    let _init_guard = zakura_test::init();
    let raise = ACTIVATION + 6;
    let deposit = -delta_of(&leaf("leaf-deposit", 1, ACTIVATION + 1));
    assert!(deposit > 0, "the vector deposits");
    // Room for two of the vector's deposits until the raise, for three from it.
    let schedule = vec![(0, 2 * deposit), (raise, 3 * deposit)];
    let network = Network::new_regtest(RegtestParameters {
        activation_heights: ConfiguredActivationHeights {
            vault: Some(16),
            yugen: Some(ACTIVATION),
            overwinter: Some(1),
            sapling: Some(1),
            blossom: Some(1),
            heartwood: Some(1),
            canopy: Some(1),
            ..Default::default()
        },
        yugen_test_value_cap: Some(schedule),
        ..Default::default()
    });
    assert_eq!(network.yugen_pool_cap(Height(raise - 1)), 2 * deposit);
    assert_eq!(network.yugen_pool_cap(Height(raise)), 3 * deposit);
    let (dir, empty_dir) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let (db, empty) = (open_db(&network, &dir), open_db(&network, &empty_dir));
    let mut chain = empty_chain(&network);

    let block = |h: u32, fork: u8, seeds: &[u32]| {
        let txs = seeds
            .iter()
            .map(|seed| leaf("leaf-deposit", *seed, h))
            .collect();
        (Height(h), hash_at(h, fork), block_of(txs))
    };
    let refusal = |chain: &Chain, b: &(Height, block::Hash, Arc<Block>)| {
        let view = ChainYugenView { chain, db: &empty };
        let parent = view.tip();
        let parent_root = parent
            .as_ref()
            .and_then(|p| view.block_record(Height(p.height)).map(|r| r.root_after));
        match block_transition(
            &network,
            &view,
            &NoCoins,
            parent.as_ref(),
            parent_root,
            &b.2,
            b.0,
            b.1,
            &hashes(&b.2),
            true,
        ) {
            Err(TransitionError::Rejected(_, reject)) => Some(reject.reason),
            Ok(_) => None,
            Err(other) => panic!("a node fault: {other:?}"),
        }
    };

    // Two deposits fill the pool to the old cap, below the raise height.
    let mut common = Vec::new();
    for h in ACTIVATION - 1..raise - 1 {
        let seeds: &[u32] = if h == ACTIVATION + 1 { &[1, 2] } else { &[] };
        let b = block(h, 1, seeds);
        push(&network, &empty, &mut chain, &b);
        write(&db, &network, &b);
        common.push(b);
    }
    let full = chain.yugen_state.tip().expect("active").tip.balance;
    assert_eq!(full, 2 * deposit);

    // One block before the raise a third deposit is past the cap; at the raise it is not.
    assert_eq!(
        refusal(&chain, &block(raise - 1, 1, &[3])),
        Some("bad-yugen-value-cap")
    );
    let before = block(raise - 1, 1, &[]);
    let d_before = push(&network, &empty, &mut chain, &before);
    let at_raise = block(raise, 1, &[3]);
    assert_eq!(refusal(&chain, &at_raise), None);
    let d_raise = push(&network, &empty, &mut chain, &at_raise);
    assert_eq!(
        chain.yugen_state.tip().expect("active").tip.balance,
        3 * deposit
    );
    // A fourth is past the raised cap.
    assert_eq!(
        refusal(&chain, &block(raise + 1, 1, &[4])),
        Some("bad-yugen-value-cap")
    );

    // The reorganisation: both blocks leave the chain, and the block below the raise height
    // reads the old cap again, on the other fork too.
    chain.revert_chain_with(&d_raise, RevertPosition::Tip);
    chain.revert_chain_with(&d_before, RevertPosition::Tip);
    assert_eq!(chain.yugen_state.tip().expect("active").tip.balance, full);
    assert_eq!(
        refusal(&chain, &block(raise - 1, 2, &[3])),
        Some("bad-yugen-value-cap")
    );
    let fork_before = block(raise - 1, 2, &[]);
    push(&network, &empty, &mut chain, &fork_before);
    let fork_raise = block(raise, 2, &[5]);
    let delta = push(&network, &empty, &mut chain, &fork_raise);
    assert_eq!(
        chain.yugen_state.tip().expect("active").tip.balance,
        3 * deposit
    );

    // The finalized write path takes the same blocks to the same state.
    write(&db, &network, &fork_before);
    write(&db, &network, &fork_raise);
    assert_same(&db, delta.0.as_ref().expect("active"));
    assert_eq!(db.yugen_tip().expect("stored").balance, 3 * deposit);
}

/// A pool state that cannot take the block is a fault of this node, never a verdict on the
/// block (ycashd `state.Error("yugen-state-unavailable: …")`: no DoS, the block is not marked
/// invalid): `YugenNotAVerdict`, unscored and retryable
/// (`error::tests::a_yugen_node_fault_is_unscored_and_retryable`). A refused transfer stays a
/// verdict.
#[test]
fn an_unavailable_pool_state_is_a_node_fault_never_a_block_verdict() {
    use crate::{service::check::yugen::block_yugen_delta, ValidateContextError};
    let _init_guard = zakura_test::init();
    let network = network();
    let dir = TempDir::new().unwrap();
    let db = open_db(&network, &dir);
    let semantic = |b: &(Height, block::Hash, Arc<Block>)| SemanticallyVerifiedBlock {
        block: b.2.clone().into(),
        hash: b.1,
        height: b.0,
        new_outputs: Default::default(),
        transaction_hashes: hashes(&b.2).into(),
        deferred_pool_balance_change: None,
        auth_data_root: None,
        receipt_order: None,
        origin: crate::BlockOrigin::Network,
        yugen_leaf_proofs: crate::request::YugenLeafProofs::Trusted,
    };

    // The chain holds no pool state for the parent of a block above the activation height.
    let chain = empty_chain(&network);
    let orphaned = (
        Height(ACTIVATION + 5),
        hash_at(ACTIVATION + 5, 1),
        block_of(vec![leaf("leaf-deposit", 1, ACTIVATION + 5)]),
    );
    let fault_reason = |b: &(Height, block::Hash, Arc<Block>)| {
        let fault = block_yugen_delta(&network, &chain, &db, &semantic(b))
            .expect_err("the pool state is unavailable");
        // Never a verdict: retryable, the block's hash is not marked invalid.
        assert!(matches!(
            fault.body_verification_class(),
            zakura_header_chain::BodyVerificationClass::Retryable(_)
        ));
        match fault {
            ValidateContextError::YugenNotAVerdict { reason, .. } => reason,
            other => panic!("a verdict: {other:?}"),
        }
    };
    // ycash6 `yugen::NodeFault`: `yugen-verifier-failed`, and from the fifth failure of the
    // same body `yugen-verifier-gave-up`; still no verdict.
    for _ in 1..crate::service::yugen::NODE_FAULT_TRIES_MAX {
        assert_eq!(fault_reason(&orphaned), "yugen-verifier-failed");
    }
    assert_eq!(fault_reason(&orphaned), "yugen-verifier-gave-up");
    assert_eq!(fault_reason(&orphaned), "yugen-verifier-gave-up");
    // The count is the body's, not the block hash's: the same hash delivered with other proof
    // bytes (which no hash covers) starts again, so an honest copy is never given up on
    // because of another delivery.
    let mut other_proofs = (*orphaned.2).clone();
    let mut leaf_tx = (*other_proofs.transactions[0]).clone();
    if let Transaction::V4 {
        yugen: Some(field), ..
    } = &mut leaf_tx
    {
        field.proof_a.push(0xff);
    }
    assert_eq!(leaf_tx.hash(), other_proofs.transactions[0].hash());
    other_proofs.transactions[0] = Arc::new(leaf_tx);
    let other_delivery = (orphaned.0, orphaned.1, Arc::new(other_proofs));
    assert_eq!(fault_reason(&other_delivery), "yugen-verifier-failed");
    assert_eq!(fault_reason(&orphaned), "yugen-verifier-gave-up");
    // The give-up lasts ten minutes (ycash6 `HELPER_GIVEUP_SECONDS`); then a new count.
    let body = crate::service::yugen::yugen_body_key(orphaned.1, &orphaned.2);
    let later = |seconds: u64| std::time::Instant::now() + std::time::Duration::from_secs(seconds);
    assert_eq!(
        crate::service::yugen::yugen_node_fault_at(body, later(599)),
        "yugen-verifier-gave-up"
    );
    assert_eq!(
        crate::service::yugen::yugen_node_fault_at(body, later(601)),
        "yugen-verifier-failed"
    );

    // With the state available the same kind of block gets its verdict.
    let mut chain = empty_chain(&network);
    for b in corpus(ACTIVATION - 1, ACTIVATION + 2, 1) {
        push(&network, &db, &mut chain, &b);
    }
    let twice = (
        Height(ACTIVATION + 2),
        hash_at(ACTIVATION + 2, 1),
        block_of(vec![
            leaf("leaf-deposit", 7, ACTIVATION + 2),
            leaf("leaf-deposit", 7, ACTIVATION + 2),
        ]),
    );
    let verdict = block_yugen_delta(&network, &chain, &db, &semantic(&twice))
        .expect_err("a nullifier spent twice");
    match &verdict {
        ValidateContextError::YugenRejected { reason, .. } => {
            assert_eq!(reason, "bad-yugen-nullifier-spent")
        }
        other => panic!("not a verdict: {other:?}"),
    }

    // TEST ONLY, regtest (`yugen.test_connect_faults`, ycash6 `-yugentestfault`): the next
    // block finds the state unavailable, a node fault and no verdict; tried again, the same
    // block connects.
    let good = (
        Height(ACTIVATION + 2),
        hash_at(ACTIVATION + 2, 1),
        block_of(vec![leaf("leaf-deposit", 7, ACTIVATION + 2)]),
    );
    crate::service::yugen::set_yugen_test_connect_faults(1);
    match block_yugen_delta(&network, &chain, &db, &semantic(&good)) {
        Err(ValidateContextError::YugenNotAVerdict { reason, .. }) => {
            assert_eq!(reason, "yugen-verifier-failed")
        }
        other => panic!("not a node fault: {other:?}"),
    }
    let delta = block_yugen_delta(&network, &chain, &db, &semantic(&good)).expect("connects");
    chain.update_chain_tip_with(&delta).expect("pushes");
    assert_eq!(
        ChainYugenView {
            chain: &chain,
            db: &db
        }
        .tip()
        .expect("a pool tip")
        .height,
        ACTIVATION + 2
    );
    // Before Yugen's activation no fault is taken.
    crate::service::yugen::set_yugen_test_connect_faults(1);
    let early = (
        Height(ACTIVATION - 2),
        hash_at(ACTIVATION - 2, 1),
        block_of(Vec::new()),
    );
    assert!(block_yugen_delta(&network, &empty_chain(&network), &db, &semantic(&early)).is_ok());
    crate::service::yugen::set_yugen_test_connect_faults(0);
}

/// Review H-1: the contextual check accepts a Yugen leaf only when the semantic verifier
/// verified its proofs against the anchor the chain holds. The verifier reads the anchor from
/// the state before the block is queued; when that read finds no anchor (the parent's chain
/// not known to it yet) the leaf is not verified, and a parent that commits afterwards must
/// not turn it into an accepted leaf. Every such delivery is a node fault (the block is
/// verified again), never an accepted block and never a verdict; a block the pool rules
/// refuse keeps its verdict.
#[test]
fn a_leaf_is_accepted_only_with_proofs_verified_against_the_chains_anchor() {
    use crate::{
        request::YugenLeafProofs,
        service::{check::yugen::block_yugen_delta, yugen::YugenAnchorRead},
        ValidateContextError,
    };
    let _init_guard = zakura_test::init();
    let network = network();
    let dir = TempDir::new().unwrap();
    let db = open_db(&network, &dir);
    let mut chain = empty_chain(&network);
    for b in corpus(ACTIVATION - 1, ACTIVATION + 2, 1) {
        push(&network, &db, &mut chain, &b);
    }
    let h = ACTIVATION + 2;
    let good = (
        Height(h),
        hash_at(h, 1),
        block_of(vec![leaf("leaf-deposit", 0x51, h)]),
    );
    let with = |b: &(Height, block::Hash, Arc<Block>), proofs: YugenLeafProofs| {
        block_yugen_delta(
            &network,
            &chain,
            &db,
            &SemanticallyVerifiedBlock {
                block: b.2.clone().into(),
                hash: b.1,
                height: b.0,
                new_outputs: Default::default(),
                transaction_hashes: hashes(&b.2).into(),
                deferred_pool_balance_change: None,
                auth_data_root: None,
                receipt_order: None,
                origin: crate::BlockOrigin::Network,
                yugen_leaf_proofs: proofs,
            },
        )
    };
    let is_fault = |r: Result<YugenDelta, ValidateContextError>| match r {
        Err(fault @ ValidateContextError::YugenNotAVerdict { .. }) => {
            assert!(matches!(
                fault.body_verification_class(),
                zakura_header_chain::BodyVerificationClass::Retryable(_)
            ));
        }
        Ok(_) => panic!("a leaf without verified proofs was accepted"),
        Err(other) => panic!("a verdict: {other:?}"),
    };
    let anchor = ChainYugenView {
        chain: &chain,
        db: &db,
    }
    .anchor(Height(ACTIVATION))
    .expect("the activation block is an anchor");
    let verified = |list: Vec<(usize, u32, kogany_yugen::state::AnchorRecord)>| {
        YugenLeafProofs::Verified(list.into())
    };

    // The race's outcome: the verifier read no anchor and verified nothing; the parent is on
    // the chain by now and holds the anchor.
    is_fault(with(&good, verified(Vec::new())));
    is_fault(with(&good, YugenLeafProofs::Unverified));
    // Verified, but against another anchor (another fork's block at the anchor height, another
    // root), at another anchor height, or another transaction of the block.
    let mut other_block = anchor;
    other_block.block_hash[0] ^= 1;
    is_fault(with(&good, verified(vec![(0, ACTIVATION, other_block)])));
    let mut other_root = anchor;
    other_root.root[0] ^= 1;
    is_fault(with(&good, verified(vec![(0, ACTIVATION, other_root)])));
    is_fault(with(&good, verified(vec![(0, ACTIVATION + 16, anchor)])));
    is_fault(with(&good, verified(vec![(1, ACTIVATION, anchor)])));
    // Verified against the chain's anchor: accepted. A block this node committed before too.
    assert!(with(&good, verified(vec![(0, ACTIVATION, anchor)])).is_ok());
    assert!(with(&good, YugenLeafProofs::Trusted).is_ok());
    // Two leaves: each needs its own evidence.
    let two = (
        Height(h),
        hash_at(h, 1),
        block_of(vec![
            leaf("leaf-deposit", 0x52, h),
            leaf("leaf-deposit", 0x53, h),
        ]),
    );
    is_fault(with(&two, verified(vec![(0, ACTIVATION, anchor)])));
    assert!(with(
        &two,
        verified(vec![(0, ACTIVATION, anchor), (1, ACTIVATION, anchor)])
    )
    .is_ok());
    // A block the pool rules refuse keeps its verdict, whatever was verified.
    let twice = (
        Height(h),
        hash_at(h, 1),
        block_of(vec![
            leaf("leaf-deposit", 0x54, h),
            leaf("leaf-deposit", 0x54, h),
        ]),
    );
    assert!(matches!(
        with(&twice, YugenLeafProofs::Unverified),
        Err(ValidateContextError::YugenRejected { reason, .. })
            if reason == "bad-yugen-nullifier-spent"
    ));
    // A block without a Yugen leaf needs no evidence.
    let plain = (Height(h), hash_at(h, 1), block_of(Vec::new()));
    assert!(with(&plain, YugenLeafProofs::Unverified).is_ok());

    // The read the verifier makes: a parent on no chain is "unknown", never "no anchor".
    assert_eq!(
        crate::service::yugen::yugen_anchor_by_parent(
            std::iter::empty(),
            &db,
            hash_at(h - 1, 1),
            Height(ACTIVATION)
        ),
        YugenAnchorRead::ParentUnknown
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
        &NoCoins,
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

    // The write path of a block that passed contextual validation is strict: a transfer the
    // finalized state refuses fails the write (no panic, no verdict, nothing skipped).
    use crate::service::finalized_state::yugen::finalized_block_transition;
    let mut validated = finalized(again.0, again.1, &again.2);
    validated.yugen_contextual = true;
    match finalized_block_transition(&db, &validated) {
        Err(error @ crate::ValidateContextError::YugenNotAVerdict { .. }) => {
            assert!(matches!(
                error.body_verification_class(),
                zakura_header_chain::BodyVerificationClass::Retryable(_)
            ));
            assert!(error.to_string().contains("yugen-state-unavailable"));
        }
        other => panic!("the write of a validated block fails closed: {other:?}"),
    }
    // A pool state that is not at the block's parent: an error for either origin, no panic.
    let orphan = (Height(h + 5), hash_at(h + 5, 3), block_of(vec![]));
    for contextual in [false, true] {
        let mut block = finalized(orphan.0, orphan.1, &orphan.2);
        block.yugen_contextual = contextual;
        assert!(matches!(
            finalized_block_transition(&db, &block),
            Err(crate::ValidateContextError::YugenNotAVerdict { .. })
        ));
    }

    // The total write path (a checkpoint-verified block) applies the fresh deposit only.
    let total =
        finalized_block_transition(&db, &finalized(again.0, again.1, &again.2)).expect("total");
    assert_eq!(total.skipped.len(), 1);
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
        &NoCoins,
        None,
        None,
        &activation.2,
        activation.0,
        activation.1,
        &[],
        true,
    )
    .expect("the empty activation block applies")
    .yugen
    .expect("at activation");
    let mut tip = parent.tip.clone();
    tip.height = ACTIVATION;
    let strict = block_transition(
        &network,
        &view,
        &NoCoins,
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

// Package Y8: a bundle's coins where it stands in its block, in the chain and in a reorg.

/// A P2PKH script (`DepositScriptOk`).
const P2PKH: [u8; 25] = {
    let mut s = [7u8; 25];
    s[0] = 0x76;
    s[1] = 0xa9;
    s[2] = 0x14;
    s[23] = 0x88;
    s[24] = 0xac;
    s
};

/// The parent chain's coins and the YED module's tracked set, for a bundle's decisions.
#[derive(Default)]
struct TestCoins {
    coins: std::collections::HashMap<transparent::OutPoint, transparent::OrderedUtxo>,
    tracked: std::collections::HashSet<transparent::OutPoint>,
}

impl YugenCoinsRead for TestCoins {
    fn parent_utxo(&self, outpoint: &transparent::OutPoint) -> Option<transparent::OrderedUtxo> {
        self.coins.get(outpoint).cloned()
    }
    fn module_tracks(&self, outpoints: &[Outpoint]) -> Vec<bool> {
        outpoints
            .iter()
            .map(|p| self.tracked.contains(&zakura_outpoint(p)))
            .collect()
    }
}

fn coin_outpoint(i: u8) -> transparent::OutPoint {
    transparent::OutPoint {
        hash: transaction::Hash([0xc0 ^ i; 32]),
        index: u32::from(i),
    }
}

fn p2pkh_coin(value: u64) -> transparent::OrderedUtxo {
    transparent::OrderedUtxo::new(
        transparent::Output {
            value: Amount::try_from(i64::try_from(value).unwrap()).unwrap(),
            lock_script: transparent::Script::new(&P2PKH),
        },
        Height(20),
        1,
    )
}

/// The YV `bundle-records` transaction (a deposit of two coins with change, a withdrawal, a
/// plain transfer) for a block at `height` on `chain`: anchored at its last grid height, fresh
/// nullifiers and commitments from `seed`, and the deposit spending [`coin_outpoint`] 1 and 2,
/// whose values balance it. Returns the coins too.
fn bundle_records(
    chain: &Chain,
    db: &ZakuraDb,
    height: u32,
    seed: u8,
) -> (Arc<Transaction>, TestCoins) {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/yugen/yv/transactions.json");
    let doc: serde_json::Value =
        serde_json::from_slice(&std::fs::read(path).expect("read")).expect("JSON");
    let v = doc["transactions"]
        .as_array()
        .expect("transactions")
        .iter()
        .find(|v| v["name"] == "bundle-records")
        .expect("the vector exists");
    let mut tx: Transaction = hex::decode(v["encoding"].as_str().expect("hex"))
        .expect("hex")
        .zcash_deserialize_into()
        .expect("the vector deserializes");
    let ha = (height - 1) / 16 * 16;
    let record = ChainYugenView { chain, db }
        .block_record(Height(ha))
        .expect("the anchor block is on the chain");
    let slot = ((ha / 16) & 0xff) as u8;
    let mut coins = TestCoins::default();
    if let Transaction::V4 {
        yugen: Some(field), ..
    } = &mut tx
    {
        let mut b = kogany_yugen::bundle::decode(&field.transfer).expect("the vector decodes");
        for a in &mut b.anchors {
            a.slot = slot;
            a.anchor_root = record.root_after;
            a.reg_root = registry_root();
            a.block_hash = record.hash;
        }
        b.anchors.truncate(1);
        for (j, r) in b.records.iter_mut().enumerate() {
            r.transfer.anchor_slot = slot;
            for (i, nf) in r.transfer.nf.iter_mut().enumerate() {
                *nf = [seed; 32];
                nf[0] = j as u8;
                nf[1] = i as u8;
            }
            for (i, cm) in r.transfer.cm.iter_mut().enumerate() {
                *cm = [seed; 48];
                cm[0] = j as u8;
                cm[1] = i as u8;
            }
        }
        let deposit = b
            .records
            .iter_mut()
            .find(|r| r.transfer.value_balance < 0)
            .expect("a deposit");
        let owed = deposit.transfer.value_balance.unsigned_abs()
            + kogany_yugen::bundle::record_vout(deposit)
                .iter()
                .map(|(value, _)| value)
                .sum::<u64>();
        assert_eq!(deposit.vin.len(), 2);
        for (i, input) in deposit.vin.iter_mut().enumerate() {
            let outpoint = coin_outpoint(i as u8 + 1);
            input.prevout = Outpoint {
                txid: outpoint.hash.0,
                index: outpoint.index,
            };
            let value = if i == 0 { owed - 1_000 } else { 1_000 };
            coins.coins.insert(outpoint, p2pkh_coin(value));
        }
        field.transfer = b.encode();
        kogany_yugen::bundle::decode(&field.transfer).expect("the rewritten bundle decodes");
    }
    (Arc::new(tx), coins)
}

/// A transaction spending `outpoint` (the YV `leaf-deposit` with its first input moved).
fn spender(outpoint: transparent::OutPoint, seed: u32, height: u32) -> Arc<Transaction> {
    let mut tx = (*leaf("leaf-deposit", seed, height)).clone();
    if let Transaction::V4 { inputs, .. } = &mut tx {
        if let Some(transparent::Input::PrevOut { outpoint: o, .. }) = inputs.first_mut() {
            *o = outpoint;
        }
    }
    Arc::new(tx)
}

/// The leaf corpus to `ACTIVATION + 40` on a chain, and the bundle block's height.
fn chain_for_bundles(network: &Network, db: &ZakuraDb) -> (Chain, u32) {
    let mut chain = empty_chain(network);
    for b in &corpus(ACTIVATION - 3, ACTIVATION + 40, 3) {
        push(network, db, &mut chain, b);
    }
    (chain, ACTIVATION + 40)
}

fn transition(
    network: &Network,
    db: &ZakuraDb,
    chain: &Chain,
    coins: &TestCoins,
    block: &(Height, block::Hash, Arc<Block>),
    strict: bool,
) -> Result<BlockTransition, TransitionError> {
    let view = ChainYugenView { chain, db };
    let parent = view.tip();
    let parent_root = parent
        .as_ref()
        .and_then(|p| view.block_record(Height(p.height)).map(|r| r.root_after));
    block_transition(
        network,
        &view,
        coins,
        parent.as_ref(),
        parent_root,
        &block.2,
        block.0,
        block.1,
        &hashes(&block.2),
        strict,
    )
}

/// The first block above a finalized tip past activation (a checkpoint sync) reads its parent
/// from the finalized state while the non-finalized chain is still empty, with and without a
/// bundle, and never panics.
#[test]
fn the_first_block_on_an_empty_chain_reads_the_finalized_state() {
    let _init_guard = zakura_test::init();
    let network = network();
    let dir = TempDir::new().unwrap();
    let db = open_db(&network, &dir);
    let h = ACTIVATION + 40;
    let mut blocks = corpus(ACTIVATION - 3, h + 1, 3);
    let next = blocks.pop().expect("the block at h");
    for b in &blocks {
        write(&db, &network, b);
    }
    let tip = db.yugen_tip().expect("the finalized pool state");
    let chain = empty_chain(&network);
    let view = ChainYugenView {
        chain: &chain,
        db: &db,
    };
    assert_eq!(view.tip(), Some(tip.clone()));
    assert!(view.block_record(Height(tip.height)).is_some());
    assert_eq!(
        view.block_record(Height(h)),
        db.yugen_block_record(Height(h))
    );

    // Without a bundle: a leaf block.
    let mut leaf_chain = chain.clone();
    let delta = push(&network, &db, &mut leaf_chain, &next);
    assert_eq!(delta.0.expect("above activation").height(), h);

    // With a bundle.
    let (bundle, coins) = bundle_records(&chain, &db, h, 0xb1);
    let block = (Height(h), hash_at(h, 3), block_of(vec![bundle]));
    let t = transition(&network, &db, &chain, &coins, &block, true).expect("applies");
    assert_eq!(t.bundles.len(), 1);
}

/// `Yugen.BundleVbRecordsConnect`'s node half: an applied deposit spends its coins, the record
/// outputs are created at the bundle's txid with indices across every record, `B` moves by
/// every transfer, and the strict and the total transitions agree; the chain takes the coins
/// and a reorg gives them back.
#[test]
fn a_bundle_moves_its_coins_and_a_reorg_restores_them() {
    let _init_guard = zakura_test::init();
    let network = network();
    let empty_dir = TempDir::new().unwrap();
    let empty = open_db(&network, &empty_dir);
    let (mut chain, h) = chain_for_bundles(&network, &empty);
    let (bundle, coins) = bundle_records(&chain, &empty, h, 0xb1);
    let txid = bundle.hash();
    let block = (Height(h), hash_at(h, 3), block_of(vec![bundle.clone()]));

    let strict = transition(&network, &empty, &chain, &coins, &block, true).expect("applies");
    let total = transition(&network, &empty, &chain, &coins, &block, false).expect("applies");
    assert_eq!(strict, total);
    assert_eq!(strict.bundles.len(), 1);
    let bc = &strict.bundles[0];
    assert_eq!(bc.applied, vec![true, true, true]);
    assert_eq!(bc.skipped_fees, 0);
    assert_eq!(
        bc.spent.iter().map(|s| s.0).collect::<Vec<_>>(),
        vec![coin_outpoint(1), coin_outpoint(2)]
    );
    assert_eq!(
        bc.created.iter().map(|c| c.0).collect::<Vec<_>>(),
        vec![
            transparent::OutPoint {
                hash: txid,
                index: 0
            },
            transparent::OutPoint {
                hash: txid,
                index: 1
            },
        ]
    );
    // Created (change and the withdrawal's output) less spent (the deposit and its change).
    assert_eq!(bc.transparent_delta, 400_000 - 3_500_000);
    let yugen = strict.yugen.clone().expect("above activation");
    assert_eq!(yugen.record.masks, vec![(txid.0, vec![true, true, true])]);
    assert_eq!(yugen.record.nfs_added.len(), 6);
    assert_eq!(yugen.commitments.len(), 6);
    let parent_balance = ChainYugenView {
        chain: &chain,
        db: &empty,
    }
    .tip()
    .unwrap()
    .balance;
    // A deposit raises B by its amount; every transfer pays its fee out of B.
    assert_eq!(
        yugen.tip.balance,
        parent_balance + 3_500_000 - 400_000 - 3 * 100_000
    );

    // The chain takes the coins with the block, and gives them back when it is popped.
    let delta = YugenDelta(
        strict.yugen.clone().map(Arc::new),
        Arc::new(strict.bundles.clone()),
    );
    let before = chain.yugen_state.clone();
    chain.update_chain_tip_with(&delta).expect("pushes");
    hold_block(&network, &mut chain, &block, &delta);
    for (outpoint, utxo) in &bc.created {
        assert_eq!(chain.created_utxo(outpoint), Some(utxo.utxo.clone()));
    }
    for (outpoint, _, _) in &bc.spent {
        assert!(chain.spent_utxos.contains_key(outpoint));
    }
    chain.revert_chain_with(&delta, RevertPosition::Tip);
    chain.blocks.remove(&block.0);
    assert_eq!(chain.yugen_state, before);
    for (outpoint, _) in &bc.created {
        assert_eq!(chain.created_utxo(outpoint), None);
    }
    for (outpoint, _, _) in &bc.spent {
        assert!(!chain.spent_utxos.contains_key(outpoint));
    }
    // Pushed again after the reorg, the same block gives the same transition.
    let again = transition(&network, &empty, &chain, &coins, &block, true).expect("applies");
    assert_eq!(again, strict);
}

/// S2 where the bundle stands: a deposit coin missing, spent by an earlier transaction of the
/// block, or tracked by the YED module (N-D12) is a skip (its fee is not the block's, its
/// record outputs are never created and their indices do not move); a later transaction may not
/// spend a coin a deposit took.
#[test]
fn deposit_coins_are_decided_where_the_bundle_stands() {
    let _init_guard = zakura_test::init();
    let network = network();
    let empty_dir = TempDir::new().unwrap();
    let empty = open_db(&network, &empty_dir);
    let (chain, h) = chain_for_bundles(&network, &empty);
    let (bundle, coins) = bundle_records(&chain, &empty, h, 0xb2);
    let txid = bundle.hash();
    let skipped = |coins: &TestCoins, txs: Vec<Arc<Transaction>>| {
        let block = (Height(h), hash_at(h, 3), block_of(txs));
        let t = transition(&network, &empty, &chain, coins, &block, true).expect("applies");
        let bc = t.bundles.into_iter().next().expect("the bundle");
        assert_eq!(bc.applied, vec![false, true, true]);
        assert_eq!(bc.skipped_fees, 100_000);
        assert!(bc.spent.is_empty());
        assert_eq!(
            bc.created.iter().map(|c| c.0).collect::<Vec<_>>(),
            vec![transparent::OutPoint {
                hash: txid,
                index: 1
            }]
        );
        assert_eq!(bc.transparent_delta, 400_000);
    };

    let mut missing = TestCoins::default();
    missing
        .coins
        .insert(coin_outpoint(1), coins.coins[&coin_outpoint(1)].clone());
    skipped(&missing, vec![bundle.clone()]);

    let mut tracked = TestCoins {
        coins: coins.coins.clone(),
        ..Default::default()
    };
    tracked.tracked.insert(coin_outpoint(2));
    skipped(&tracked, vec![bundle.clone()]);

    let earlier = spender(coin_outpoint(2), 0xe0, h);
    skipped(&coins, vec![earlier, bundle.clone()]);

    let later = spender(coin_outpoint(2), 0xe1, h);
    let block = (
        Height(h),
        hash_at(h, 3),
        block_of(vec![bundle, later.clone()]),
    );
    match transition(&network, &empty, &chain, &coins, &block, true) {
        Err(TransitionError::Rejected(by, reject)) => {
            assert_eq!(by, later.hash());
            assert_eq!(reject.reason, "bad-txns-inputs-missingorspent");
        }
        other => panic!("a deposited coin is spent: {other:?}"),
    }
}

/// The coins of a test over the coins of a chain (the record outputs its bundles created).
struct OverChain<'a>(&'a TestCoins, crate::service::check::yugen::ChainCoins<'a>);

impl YugenCoinsRead for OverChain<'_> {
    fn parent_utxo(&self, outpoint: &transparent::OutPoint) -> Option<transparent::OrderedUtxo> {
        self.0
            .parent_utxo(outpoint)
            .or_else(|| self.1.parent_utxo(outpoint))
    }
    fn module_tracks(&self, outpoints: &[Outpoint]) -> Vec<bool> {
        self.0.module_tracks(outpoints)
    }
}

/// S2 over the coins ycashd's view never holds (review C-1): a bundled deposit naming an
/// output whose script begins with `OP_RETURN` or is longer than 10,000 bytes (ycashd
/// `CScript::IsUnspendable`; pruned by `CCoins::FromTx` and from a bundle's record outputs),
/// of an ordinary transaction or a record output of an earlier bundle, names a missing coin:
/// a skip, the block valid. Zakura's UTXO set holds such outputs, so without the rule the
/// deposit applied and failed B6, a verdict ycashd does not give. A coinbase coin, mature or
/// not, is a skip too (N-D13). A coin both nodes hold that is no deposit template (P2SH, a
/// script of exactly 10,000 bytes) fails B6 on both.
#[test]
fn a_deposit_naming_a_coin_ycashd_never_holds_is_skipped() {
    let _init_guard = zakura_test::init();
    let network = network();
    let empty_dir = TempDir::new().unwrap();
    let empty = open_db(&network, &empty_dir);
    let (mut chain, h) = chain_for_bundles(&network, &empty);
    let (bundle, coins) = bundle_records(&chain, &empty, h, 0xc1);
    let block = (Height(h), hash_at(h, 3), block_of(vec![bundle.clone()]));
    let with_first_coin = |change: &dyn Fn(&mut transparent::OrderedUtxo)| {
        let mut coins = TestCoins {
            coins: coins.coins.clone(),
            ..Default::default()
        };
        change(coins.coins.get_mut(&coin_outpoint(1)).expect("the coin"));
        transition(&network, &empty, &chain, &coins, &block, true)
    };
    let script = |bytes: Vec<u8>| {
        move |utxo: &mut transparent::OrderedUtxo| {
            utxo.utxo.output.lock_script = transparent::Script::new(&bytes)
        }
    };
    let skipped = |r: Result<BlockTransition, TransitionError>| {
        let bc = r.expect("the block is valid").bundles.remove(0);
        assert_eq!(bc.applied, vec![false, true, true]);
        assert_eq!(bc.skipped_fees, 100_000);
        assert!(bc.spent.is_empty());
    };
    let refused = |r: Result<BlockTransition, TransitionError>| match r {
        Err(TransitionError::Rejected(_, reject)) => {
            assert_eq!(reject.reason, "bad-yugen-bundle-deposit-coin");
            assert_eq!(reject.misbehavior_score(), 100);
        }
        other => panic!("B6 refuses a coin that is no deposit template: {other:?}"),
    };

    // Missing on ycashd: OP_RETURN alone, OP_RETURN with data, 10,001 bytes of anything
    // (a P2PKH prefix included).
    skipped(with_first_coin(&script(vec![0x6a])));
    skipped(with_first_coin(&script(vec![0x6a, 0x02, 0xab, 0xcd])));
    skipped(with_first_coin(&script(vec![0x51; 10_001])));
    let mut long_p2pkh = P2PKH.to_vec();
    long_p2pkh.resize(10_001, 0x61);
    skipped(with_first_coin(&script(long_p2pkh)));
    // Held by both: 10,000 bytes, an empty script, P2SH, a zero-value P2SH coin. B6 refuses.
    refused(with_first_coin(&script(vec![0x51; 10_000])));
    refused(with_first_coin(&script(Vec::new())));
    let mut p2sh = vec![0xa9, 0x14];
    p2sh.extend([0x11; 20]);
    p2sh.push(0x87);
    refused(with_first_coin(&script(p2sh.clone())));
    refused(with_first_coin(&|utxo| {
        utxo.utxo.output.lock_script = transparent::Script::new(&p2sh);
        utxo.utxo.output.value = Amount::zero();
    }));
    // A zero-value P2PKH coin is a coin on both: the deposit applies and does not balance.
    match with_first_coin(&|utxo| utxo.utxo.output.value = Amount::zero()) {
        Err(TransitionError::Rejected(_, reject)) => {
            assert_eq!(reject.reason, "bad-yugen-bundle-deposit-balance")
        }
        other => panic!("the deposit does not balance: {other:?}"),
    }
    // A coinbase coin: immature (created in the parent block), mature, P2PKH or not.
    skipped(with_first_coin(&|utxo| {
        utxo.utxo.from_coinbase = true;
        utxo.utxo.height = Height(h - 1);
    }));
    skipped(with_first_coin(&|utxo| {
        utxo.utxo.from_coinbase = true;
        utxo.utxo.height = Height(1);
    }));
    skipped(with_first_coin(&|utxo| {
        utxo.utxo.from_coinbase = true;
        utxo.utxo.height = Height(h - 1);
        utxo.utxo.output.lock_script = transparent::Script::new(&p2sh);
    }));

    // An OP_RETURN record output of an earlier bundle. The first bundle's withdrawal pays to
    // an OP_RETURN script; Zakura's chain holds the output, ycashd's view does not.
    let mut first = (*bundle).clone();
    if let Transaction::V4 {
        yugen: Some(field), ..
    } = &mut first
    {
        let mut b = kogany_yugen::bundle::decode(&field.transfer).unwrap();
        let withdrawal = b
            .records
            .iter_mut()
            .find(|r| r.transfer.value_balance > 0)
            .expect("a withdrawal");
        let outputs = kogany_yugen::bundle::record_vout(withdrawal);
        assert_eq!(outputs.len(), 1);
        let mut vout = vec![1u8];
        vout.extend(outputs[0].0.to_le_bytes());
        vout.extend([2, 0x6a, 0x00]);
        withdrawal.vout = Some(vout);
        field.transfer = b.encode();
    }
    let first = Arc::new(first);
    let first_block = (Height(h), hash_at(h, 3), block_of(vec![first.clone()]));
    let mined = transition(&network, &empty, &chain, &coins, &first_block, true).expect("applies");
    assert_eq!(mined.bundles[0].applied, vec![true, true, true]);
    let op_return = mined.bundles[0]
        .created
        .iter()
        .find(|(_, utxo)| utxo.utxo.output.lock_script.as_raw_bytes() == [0x6a, 0x00])
        .map(|(outpoint, _)| *outpoint)
        .expect("the record output is created here");
    let delta = YugenDelta(mined.yugen.map(Arc::new), Arc::new(mined.bundles));
    chain.update_chain_tip_with(&delta).expect("pushes");
    hold_block(&network, &mut chain, &first_block, &delta);
    assert!(chain.created_utxo(&op_return).is_some());

    let (mut second, second_coins) = {
        let (tx, coins) = bundle_records(&chain, &empty, h + 1, 0xc2);
        ((*tx).clone(), coins)
    };
    if let Transaction::V4 {
        yugen: Some(field), ..
    } = &mut second
    {
        let mut b = kogany_yugen::bundle::decode(&field.transfer).unwrap();
        let deposit = b
            .records
            .iter_mut()
            .find(|r| r.transfer.value_balance < 0)
            .expect("a deposit");
        deposit.vin[0].prevout = Outpoint {
            txid: op_return.hash.0,
            index: op_return.index,
        };
        field.transfer = b.encode();
    }
    let second_block = (
        Height(h + 1),
        hash_at(h + 1, 3),
        block_of(vec![Arc::new(second)]),
    );
    let view = ChainYugenView {
        chain: &chain,
        db: &empty,
    };
    let parent = view.tip();
    let parent_root = parent
        .as_ref()
        .and_then(|p| view.block_record(Height(p.height)).map(|r| r.root_after));
    skipped(block_transition(
        &network,
        &view,
        &OverChain(
            &second_coins,
            crate::service::check::yugen::ChainCoins {
                chain: &chain,
                db: &empty,
            },
        ),
        parent.as_ref(),
        parent_root,
        &second_block.2,
        second_block.0,
        second_block.1,
        &hashes(&second_block.2),
        true,
    ));
}

/// B2 and B6 at the node: a bundle anchored at a root the chain does not hold, or whose deposit
/// coin is no P2PKH or `TX_PQPKH` output, refuses the block; the total path skips it whole.
#[test]
fn a_refused_bundle_refuses_the_block_and_the_write_path_skips_it() {
    let _init_guard = zakura_test::init();
    let network = network();
    let empty_dir = TempDir::new().unwrap();
    let empty = open_db(&network, &empty_dir);
    let (chain, h) = chain_for_bundles(&network, &empty);
    let (bundle, mut coins) = bundle_records(&chain, &empty, h, 0xb3);
    let block = (Height(h), hash_at(h, 3), block_of(vec![bundle.clone()]));

    let mut bad_root = (*bundle).clone();
    if let Transaction::V4 {
        yugen: Some(field), ..
    } = &mut bad_root
    {
        let mut b = kogany_yugen::bundle::decode(&field.transfer).unwrap();
        b.anchors[0].anchor_root[0] ^= 1;
        field.transfer = b.encode();
    }
    let bad = (Height(h), hash_at(h, 3), block_of(vec![Arc::new(bad_root)]));
    match transition(&network, &empty, &chain, &coins, &bad, true) {
        Err(TransitionError::Rejected(_, reject)) => {
            assert_eq!(reject.reason, "bad-yugen-bundle-anchor-root")
        }
        other => panic!("the anchor root is not the chain's: {other:?}"),
    }
    let total = transition(&network, &empty, &chain, &coins, &bad, false).expect("total");
    assert!(total.bundles.is_empty());
    assert_eq!(total.skipped.len(), 1);
    assert_eq!(total.yugen.unwrap().record.nfs_added.len(), 0);

    let mut utxo = coins.coins[&coin_outpoint(1)].clone();
    utxo.utxo.output.lock_script = transparent::Script::new(&[0x51]);
    coins.coins.insert(coin_outpoint(1), utxo);
    match transition(&network, &empty, &chain, &coins, &block, true) {
        Err(TransitionError::Rejected(_, reject)) => {
            assert_eq!(reject.reason, "bad-yugen-bundle-deposit-coin")
        }
        other => panic!("the deposit coin is no template: {other:?}"),
    }
}

/// Package Y8, the masked rules (ycash6 `ApplyBlockInner`'s verify pass after
/// `ConnectBundleCoins`): a bundle's deposit inputs verify against the coins they spent,
/// signing the deposit sighash of the transfer hash; its proofs come from the block's sidecar;
/// the coinbase ends with the record run. A wrong signature, a missing sidecar entry and a
/// coinbase without the run refuse the block with ycashd's reasons.
#[test]
fn deposit_scripts_the_sidecar_and_the_record_run_are_checked_with_the_mask() {
    use kogany_yugen::{
        verify::{bundle::BundleInput, root::RootConfig, Outcome},
        yugen_ref::bundle::deposit_sighash,
    };
    use ripemd::{Digest as _, Ripemd160};
    use secp256k1::{Message, SecretKey};
    use sha2::Sha256;
    use zakura_chain::block::{YugenProofEntry, YugenSidecar};

    let _init_guard = zakura_test::init();
    let network = network();
    let empty_dir = TempDir::new().unwrap();
    let empty = open_db(&network, &empty_dir);
    let (chain, h) = chain_for_bundles(&network, &empty);
    let (bundle_tx, mut coins) = bundle_records(&chain, &empty, h, 0xb4);

    // The deposit's coins are this key's P2PKH coins, and its inputs sign for them.
    let secret_key = SecretKey::from_secret_bytes([0x3e; 32]).expect("valid secret key");
    let pubkey = secp256k1::PublicKey::from_secret_key(&secret_key).serialize();
    let hash: [u8; 20] = Ripemd160::digest(Sha256::digest(pubkey)).into();
    let mut lock = vec![0x76, 0xa9, 0x14];
    lock.extend_from_slice(&hash);
    lock.extend_from_slice(&[0x88, 0xac]);
    for utxo in coins.coins.values_mut() {
        utxo.utxo.output.lock_script = transparent::Script::new(&lock);
    }
    let branch_id = zakura_chain::parameters::NetworkUpgrade::current(&network, Height(h))
        .branch_id_on(&network)
        .map(u32::from)
        .unwrap();
    let masked = |transfer: &[u8]| {
        let input = BundleInput {
            bundle: transfer.to_vec(),
            height: h,
            branch_id,
            network: 2,
            activation: ACTIVATION,
            mode: 0,
            proof_a: Vec::new(),
            proof_b: Vec::new(),
            check_proofs: false,
            stub: false,
            applied: None,
        };
        let root = RootConfig {
            program: Default::default(),
            prefix_args: Vec::new(),
            plan: None,
        };
        match kogany_yugen::verify::bundle::verify(&input, &root, Default::default()) {
            Outcome::Accept(accept) => accept,
            other => panic!("the masked pass accepts: {other:?}"),
        }
    };
    let sign = |tx: &Transaction, good: bool| -> Arc<Transaction> {
        let mut tx = tx.clone();
        if let Transaction::V4 {
            yugen: Some(field), ..
        } = &mut tx
        {
            let accept = masked(&field.transfer);
            let mut b = kogany_yugen::bundle::decode(&field.transfer).unwrap();
            for (i, record) in b.records.iter_mut().enumerate() {
                let prevouts: Vec<Outpoint> = record.vin.iter().map(|v| v.prevout).collect();
                for (k, input) in record.vin.iter_mut().enumerate() {
                    let coin = &coins.coins[&zakura_outpoint(&input.prevout)];
                    let amount = u64::try_from(i64::from(coin.utxo.output.value)).unwrap();
                    let mut message = deposit_sighash(
                        branch_id,
                        2,
                        &accept.transfers[i].transfer_hash,
                        &prevouts,
                        u32::try_from(k).unwrap(),
                        amount,
                        &lock,
                    );
                    if !good {
                        message[0] ^= 1;
                    }
                    let der = secp256k1::ecdsa::sign(Message::from_digest(message), &secret_key)
                        .serialize_der()
                        .to_vec();
                    let mut s = vec![u8::try_from(der.len() + 1).unwrap()];
                    s.extend_from_slice(&der);
                    s.push(0x01);
                    s.push(33);
                    s.extend_from_slice(&pubkey);
                    input.script_sig = s;
                }
            }
            field.transfer = b.encode();
            // The transfer hashes do not cover the inputs' scriptSigs.
            assert_eq!(masked(&field.transfer).transfers, accept.transfers);
        }
        Arc::new(tx)
    };

    let blocks_doc: serde_json::Value = serde_json::from_slice(
        &std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../testdata/yugen/yv/blocks.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let vector_block = Block::zcash_deserialize_with_sidecar(
        &mut hex::decode(
            blocks_doc["blocks"][0]["network_encoding"]
                .as_str()
                .unwrap(),
        )
        .unwrap()
        .as_slice(),
    )
    .unwrap();
    let coinbase_with = |run: &[(Vec<u8>, u64)]| -> Arc<Transaction> {
        let mut coinbase = (*vector_block.transactions[0]).clone();
        assert!(coinbase.is_coinbase());
        let outputs = coinbase.outputs_mut();
        outputs.truncate(1);
        for (script, pay) in run {
            outputs.push(transparent::Output {
                value: Amount::try_from(i64::try_from(*pay).unwrap()).unwrap(),
                lock_script: transparent::Script::new(script),
            });
        }
        Arc::new(coinbase)
    };

    let check = |bundle: Arc<Transaction>,
                 coinbase: Arc<Transaction>,
                 sidecar: bool|
     -> Result<(), &'static str> {
        let mut block = (*block_of(vec![coinbase, bundle.clone()])).clone();
        if sidecar {
            block.yugen_proofs = YugenSidecar {
                entries: vec![YugenProofEntry {
                    txid: bundle.hash(),
                    proofs: vec![vec![1; 40], vec![2; 40]],
                }],
            };
        }
        let block = Arc::new(block);
        let b = (Height(h), hash_at(h, 3), block.clone());
        let t = transition(&network, &empty, &chain, &coins, &b, true).expect("applies");
        let semantic = SemanticallyVerifiedBlock {
            block: block.clone().into(),
            hash: b.1,
            height: b.0,
            new_outputs: Default::default(),
            transaction_hashes: hashes(&block).into(),
            deferred_pool_balance_change: None,
            auth_data_root: None,
            receipt_order: None,
            origin: crate::BlockOrigin::Network,
            yugen_leaf_proofs: crate::request::YugenLeafProofs::Trusted,
        };
        let contextual = crate::ContextuallyVerifiedBlock::with_block_and_spent_utxos(
            &network,
            semantic,
            Default::default(),
        )
        .expect("the value balance computes");
        crate::service::check::yugen::bundle_block_rules(&network, &contextual, &t.bundles)
            .map_err(|r| r.reason)
    };

    let good = sign(&bundle_tx, true);
    let accept = masked(match good.as_ref() {
        Transaction::V4 {
            yugen: Some(field), ..
        } => &field.transfer,
        _ => unreachable!(),
    });
    let run = kogany_yugen::bundle::record_run(
        accept.records.iter().map(|r| (r.script.as_slice(), r.pay)),
    )
    .unwrap();

    assert_eq!(check(good.clone(), coinbase_with(&run), true), Ok(()));
    assert_eq!(
        check(sign(&bundle_tx, false), coinbase_with(&run), true),
        Err("bad-yugen-bundle-deposit-script")
    );
    assert_eq!(
        check(good.clone(), coinbase_with(&run), false),
        Err("bad-yugen-bundle-proofs-missing")
    );
    // The vector's tree claims no record (empty scripts), so its run is empty; a run the
    // coinbase does not end with is `bundle_rules`' (`kogany-yugen` `check_coinbase`).
    if let Some(last) = run.last() {
        let mut wrong = run.clone();
        wrong.last_mut().unwrap().1 = last.1 + 1;
        assert_eq!(
            check(good.clone(), coinbase_with(&wrong), true),
            Err("bad-yugen-coinbase-record-output")
        );
    }

    // A late refusal (ycash6 addendum A-3, `yugen_bundle_once.py`'s `bad-cb-amount` case): the
    // bundle's deposit is skipped (its coins are not there, S2), so its fee is not the
    // block's; a coinbase that claims too much is refused after the block's Yugen transition
    // was computed. The transition is a value until the block is pushed: the chain's pool
    // state is where it was, and the same bundle then connects under an honest coinbase.
    let attempt = |coinbase: Arc<Transaction>| -> Result<YugenDelta, &'static str> {
        let mut block = (*block_of(vec![coinbase, good.clone()])).clone();
        block.yugen_proofs = YugenSidecar {
            entries: vec![YugenProofEntry {
                txid: good.hash(),
                proofs: vec![vec![1; 40], vec![2; 40]],
            }],
        };
        let block = Arc::new(block);
        let b = (Height(h), hash_at(h, 3), block.clone());
        let t = transition(&network, &empty, &chain, &TestCoins::default(), &b, true)
            .expect("the other transfers apply");
        assert!(t.bundles[0].skipped_fees > 0);
        let semantic = SemanticallyVerifiedBlock {
            block: block.clone().into(),
            hash: b.1,
            height: b.0,
            new_outputs: Default::default(),
            transaction_hashes: hashes(&block).into(),
            deferred_pool_balance_change: None,
            auth_data_root: None,
            receipt_order: None,
            origin: crate::BlockOrigin::Network,
            yugen_leaf_proofs: crate::request::YugenLeafProofs::Trusted,
        };
        let contextual = crate::ContextuallyVerifiedBlock::with_block_and_spent_utxos(
            &network,
            semantic,
            Default::default(),
        )
        .expect("the value balance computes");
        crate::service::check::yugen::bundle_block_rules(&network, &contextual, &t.bundles)
            .map_err(|r| {
                assert!(r.is_verdict());
                r.reason
            })?;
        Ok(YugenDelta(t.yugen.map(Arc::new), Arc::new(t.bundles)))
    };
    let tip = |chain: &Chain| ChainYugenView { chain, db: &empty }.tip();
    let before = tip(&chain);
    let greedy = {
        let mut coinbase = (*coinbase_with(&run)).clone();
        let first = &mut coinbase.outputs_mut()[0];
        first.value = (first.value + Amount::try_from(1_000_000_000i64).unwrap()).unwrap();
        Arc::new(coinbase)
    };
    assert_eq!(attempt(greedy).err(), Some("bad-cb-amount"));
    assert_eq!(tip(&chain), before);
    let delta = attempt(coinbase_with(&run)).expect("an honest coinbase");
    let mut connected = chain.clone();
    connected.update_chain_tip_with(&delta).expect("pushes");
    assert_eq!(tip(&connected).expect("a pool tip").height, h);
    assert_ne!(tip(&connected), before);
}

// Package Y9: the mempool's pool rules over a chain (`trial_over`, ycash6 `PreCheckMempoolTx`
// and `Trial`) and its staleness rule (`stale_over`, ycash6 `StaleInPool`).

/// A chain with Yugen blocks from activation to `ACTIVATION + 20`, its pool tip, and one leaf
/// the chain mined.
fn mempool_fixture(network: &Network, db: &ZakuraDb) -> (Chain, PoolTip, Arc<Transaction>) {
    let mut chain = empty_chain(network);
    let blocks = corpus(ACTIVATION - 1, ACTIVATION + 20, 6);
    let mut mined = None;
    for b in &blocks {
        push(network, db, &mut chain, b);
        mined = mined.or_else(|| b.2.transactions.first().cloned());
    }
    let tip = ChainYugenView { chain: &chain, db }
        .tip()
        .expect("a pool tip after activation");
    (chain, tip, mined.expect("the corpus mines a leaf"))
}

#[test]
fn stale_in_pool_follows_ycashd() {
    use crate::service::yugen::stale_over;
    let _init_guard = zakura_test::init();
    let network = network();
    let dir = TempDir::new().unwrap();
    let db = open_db(&network, &dir);
    let (chain, tip, mined) = mempool_fixture(&network, &db);
    let view = ChainYugenView {
        chain: &chain,
        db: &db,
    };
    let next = Height(tip.height + 1);
    // Anchored at the last grid height below `next`.
    let anchor = ((next.0 - 1) / 16) * 16;
    let fresh = leaf("leaf-deposit", 0x00ab_cdef, next.0);
    let stale = |next: Height, disconnected: Option<Height>, tx: &Transaction| {
        stale_over(
            &network,
            &view,
            &NoCoins,
            tip.balance,
            next,
            disconnected,
            tx,
        )
    };
    assert!(!stale(next, None, &fresh), "a fresh leaf is not stale");
    // On a disconnect, anchored at or above the disconnected height: stale (`removeYugenStale`).
    assert!(stale(next, Some(Height(anchor)), &fresh));
    assert!(!stale(next, Some(Height(anchor + 1)), &fresh));
    // The anchor leaves the window (96 blocks).
    assert!(stale(Height(anchor + 97), None, &fresh));
    // A nullifier the chain spent.
    assert!(
        stale(next, None, &mined),
        "a mined leaf's nullifiers are spent"
    );
    // Not a Yugen transaction: never stale.
    let plain = Transaction::V4 {
        inputs: Vec::new(),
        outputs: Vec::new(),
        lock_time: zakura_chain::transaction::LockTime::unlocked(),
        expiry_height: Height(0),
        joinsplit_data: None,
        sapling_shielded_data: None,
        yugen: None,
    };
    assert!(!stale(next, Some(Height(0)), &plain));

    // A pooled bundle whose deposit (`value_balance < 0`), taken in order from the pool
    // balance at the tip, would pass the cap of the next height: the block would skip it (S3),
    // so it is not kept (ycash6 `StaleInPool` with `DepositsFit`, review M-2). With room under
    // the cap the same bundle stays.
    let (bundle, coins) = bundle_records(&chain, &db, next.0, 0xc7);
    let cap = network.yugen_pool_cap(next);
    let bundle_stale =
        |balance: i64| stale_over(&network, &view, &coins, balance, next, None, &bundle);
    assert!(!bundle_stale(cap / 2), "room under the cap");
    assert!(bundle_stale(cap), "the deposit would be skipped");
    // Its deposit's coins gone (S2): stale whatever the balance.
    assert!(stale_over(
        &network,
        &view,
        &NoCoins,
        cap / 2,
        next,
        None,
        &bundle
    ));
}

#[test]
fn the_mempool_trial_prechecks_anchors_and_nullifiers_first() {
    use crate::service::yugen::{trial_over, YugenTrialOutcome};
    let _init_guard = zakura_test::init();
    let network = network();
    let dir = TempDir::new().unwrap();
    let db = open_db(&network, &dir);
    let (chain, tip, mined) = mempool_fixture(&network, &db);
    let view = ChainYugenView {
        chain: &chain,
        db: &db,
    };
    let at = (Height(tip.height), hash_at(tip.height, 6));
    let trial = |tx: &Arc<Transaction>| {
        trial_over(
            &network,
            &view,
            &NoCoins,
            Some(tip.clone()),
            |h| view.anchor(h),
            at,
            tx,
        )
    };
    assert!(matches!(
        trial(&mined),
        YugenTrialOutcome::PreCheck("bad-yugen-nullifier-spent")
    ));
    // An anchor slot no block of this chain resolves (a grid height above the tip).
    let ahead = leaf("leaf-plain", 0x0012_3456, tip.height + 18);
    assert!(matches!(
        trial(&ahead),
        YugenTrialOutcome::PreCheck("bad-yugen-anchor")
    ));
    // A fresh leaf passes the pre-check and is judged by the pool rules, its anchor returned.
    let fresh = leaf("leaf-deposit", 0x00ab_cdef, tip.height + 1);
    match trial(&fresh) {
        YugenTrialOutcome::Pass {
            leaf_anchor: Some((ha, _)),
            bundle: None,
        } => assert_eq!(ha, (tip.height / 16) * 16),
        other => panic!("a fresh leaf passes the trial: {other:?}"),
    }
}

/// Template policy (ycash6 `007870cf7`, `TemplateCoinbaseTail` and
/// `BlockAssembler::YugenTemplateTail`): the tail withholds the fees of the bundled transfers
/// the block skips; a failed trial is reported with its reason, or, when asked, the refused
/// transaction leaves the template with every transaction spending from it.
#[test]
fn the_template_tail_withholds_skipped_fees_and_leaves_refused_transactions_out() {
    use crate::service::yugen::{template_leaving, template_tail_with, template_trial_over};
    use zakura_chain::block::{YugenProofEntry, YugenSidecar};

    let _init_guard = zakura_test::init();
    let deposit = -delta_of(&leaf("leaf-deposit", 1, ACTIVATION + 1));
    // Room for one of the vector's leaf deposits, not for two.
    let network = Network::new_regtest(RegtestParameters {
        activation_heights: ConfiguredActivationHeights {
            vault: Some(16),
            yugen: Some(ACTIVATION),
            overwinter: Some(1),
            sapling: Some(1),
            blossom: Some(1),
            heartwood: Some(1),
            canopy: Some(1),
            ..Default::default()
        },
        yugen_test_value_cap: Some(vec![(0, deposit + deposit / 2)]),
        ..Default::default()
    });
    let dir = TempDir::new().unwrap();
    let db = open_db(&network, &dir);
    let mut chain = empty_chain(&network);
    for h in ACTIVATION - 1..ACTIVATION + 20 {
        push(
            &network,
            &db,
            &mut chain,
            &(Height(h), hash_at(h, 1), block_of(Vec::new())),
        );
    }
    let h = ACTIVATION + 20;
    let view = ChainYugenView {
        chain: &chain,
        db: &db,
    };
    let pool_tip = view.tip().expect("active");
    let parent_root = view.block_record(Height(h - 1)).map(|r| r.root_after);
    let tail = |txs: &[Arc<Transaction>], sidecar: YugenSidecar, leave_out: bool| {
        template_tail_with(txs, sidecar, leave_out, |kept, sidecar| {
            template_trial_over(
                &network,
                &view,
                &NoCoins,
                Some(&pool_tip),
                parent_root,
                (Height(h - 1), hash_at(h - 1, 1)),
                kept,
                sidecar,
            )
        })
    };

    // Two leaf deposits fit the cap alone, not together: the second is refused.
    let (first, second) = (leaf("leaf-deposit", 1, h), leaf("leaf-deposit", 2, h));
    let child = spender(
        transparent::OutPoint {
            hash: second.hash(),
            index: 0,
        },
        3,
        h,
    );
    let other = spender(coin_outpoint(9), 4, h);
    let txs = vec![first.clone(), second.clone(), child.clone()];
    assert_eq!(
        tail(std::slice::from_ref(&first), Default::default(), false),
        Ok(Default::default())
    );
    assert_eq!(
        tail(&txs, Default::default(), false),
        Err("bad-yugen-value-cap".to_owned())
    );
    let left = tail(&txs, Default::default(), true).expect("the refused one leaves");
    let mut left_out = left.left_out.clone();
    left_out.sort();
    let mut want = vec![second.hash(), child.hash()];
    want.sort();
    assert_eq!(left_out, want);
    assert_eq!((left.run.len(), left.withheld_fees), (0, 0));
    assert!(left.withheld_by_tx.is_empty());

    // A failure that names no transaction (the trial of the block as a whole): the bundle
    // selected last leaves first, twice at most, and only then every Yugen transaction
    // (ycash6's second fix pass: a culprit, never all of them first).
    let (bundle_a, _) = bundle_records(&chain, &db, h, 0xa1);
    let (bundle_b, _) = bundle_records(&chain, &db, h, 0xa2);
    let (bundle_c, _) = bundle_records(&chain, &db, h, 0xa3);
    let whole = |fails_with: usize| {
        let list = vec![
            first.clone(),
            bundle_a.clone(),
            bundle_b.clone(),
            bundle_c.clone(),
        ];
        template_tail_with(&list, Default::default(), true, |kept, _| {
            // The block as a whole is refused while it holds `fails_with` bundles or more.
            if kept.iter().filter(|tx| tx.is_yugen_bundle()).count() >= fails_with {
                Err(("bad-yugen-bundle-weight-w5".to_owned(), None))
            } else {
                Ok(Default::default())
            }
        })
        .expect("the trial passes once enough has left")
        .left_out
    };
    assert_eq!(whole(3), vec![bundle_c.hash()]);
    assert_eq!(whole(2), vec![bundle_c.hash(), bundle_b.hash()]);
    // A third failure without a name: every Yugen transaction that is left.
    let mut all = whole(1);
    all.sort();
    let mut want = vec![
        first.hash(),
        bundle_a.hash(),
        bundle_b.hash(),
        bundle_c.hash(),
    ];
    want.sort();
    assert_eq!(all, want);

    // Leaving is transitive, by an input or by a bundled deposit's input.
    let leaving = template_leaving(
        &[first.clone(), second.clone(), child.clone(), other.clone()],
        [second.hash()],
    );
    assert!(leaving.contains(&child.hash()) && leaving.contains(&second.hash()));
    assert!(!leaving.contains(&first.hash()) && !leaving.contains(&other.hash()));

    // A bundle whose deposit names coins the chain does not hold: the deposit is skipped (S2)
    // and its fee is withheld; the other transfers apply.
    let (bundle, _coins) = bundle_records(&chain, &db, h, 0xb7);
    let sidecar = YugenSidecar {
        entries: vec![YugenProofEntry {
            txid: bundle.hash(),
            proofs: vec![vec![1], vec![2]],
        }],
    };
    // (The leaf deposit before it gives the pool what the applied transfers take.)
    let got = tail(&[first.clone(), bundle.clone()], sidecar, false);
    let got = got.expect("the bundle's trial passes");
    assert_eq!(got.withheld_fees, 100_000);
    assert_eq!(got.withheld_by_tx, vec![(bundle.hash(), 100_000)]);
    assert!(got.left_out.is_empty());
}

/// Review M-1 (template): the trial runs over every template transaction, in order, so a plain
/// transaction's inputs count as in the block. A plain transaction before a bundle that spends
/// a coin the bundle's deposit names makes that deposit an S2 skip (its fee is withheld); one
/// after the bundle may not spend a coin the deposit took, and the trial names it.
#[test]
fn the_template_trial_sees_the_inputs_of_plain_transactions() {
    use crate::service::yugen::template_trial_over;
    use zakura_chain::block::{YugenProofEntry, YugenSidecar};

    let _init_guard = zakura_test::init();
    let network = network();
    let empty_dir = TempDir::new().unwrap();
    let empty = open_db(&network, &empty_dir);
    let (chain, h) = chain_for_bundles(&network, &empty);
    let (bundle, coins) = bundle_records(&chain, &empty, h, 0xd1);
    let view = ChainYugenView {
        chain: &chain,
        db: &empty,
    };
    let pool_tip = view.tip().expect("active");
    let parent_root = view.block_record(Height(h - 1)).map(|r| r.root_after);
    let trial = |txs: &[Arc<Transaction>]| {
        template_trial_over(
            &network,
            &view,
            &coins,
            Some(&pool_tip),
            parent_root,
            (Height(h - 1), hash_at(h - 1, 3)),
            txs,
            YugenSidecar {
                entries: vec![YugenProofEntry {
                    txid: bundle.hash(),
                    proofs: vec![vec![1], vec![2]],
                }],
            },
        )
    };
    // A plain transaction (no Yugen field) spending the deposit's second coin.
    let plain = {
        let mut tx = (*spender(coin_outpoint(2), 0xd2, h)).clone();
        if let Transaction::V4 { yugen, .. } = &mut tx {
            *yugen = None;
        }
        assert!(!tx.is_yugen());
        Arc::new(tx)
    };

    // Before the bundle: the coin is spent where the bundle stands, the deposit is skipped.
    let (_, withheld, by_tx) = trial(&[plain.clone(), bundle.clone()]).expect("passes");
    assert_eq!(withheld, 100_000);
    assert_eq!(by_tx, vec![(bundle.hash(), 100_000)]);
    // After the bundle: the deposit took the coin; the plain transaction is named.
    assert_eq!(
        trial(&[bundle.clone(), plain.clone()]),
        Err((
            "bad-txns-inputs-missingorspent".to_owned(),
            Some(plain.hash())
        ))
    );
    // A plain transaction spending another coin changes nothing: the deposit applies, and
    // the trial goes on to the deposit's script check (the vector's inputs are not signed
    // for these coins).
    let unrelated = {
        let mut tx = (*spender(coin_outpoint(9), 0xd3, h)).clone();
        if let Transaction::V4 { yugen, .. } = &mut tx {
            *yugen = None;
        }
        Arc::new(tx)
    };
    assert_eq!(
        trial(&[unrelated, bundle.clone()]),
        Err(("bad-yugen-bundle-deposit-script".to_owned(), None))
    );
}

/// §15.6 rule B1b (SPEC-234; ycash6 `Yugen.BundleMinedOnce`): a bundle transaction is mined at
/// most once. Without the rule the second copy of a bundle whose deposit the first block
/// skipped would apply that deposit (its other transfers are S1 skips, not failures); with it
/// the copy is refused, in the next block and in the same block, and after a reorganisation
/// that removes the first copy it is accepted again.
#[test]
fn a_bundle_is_mined_at_most_once() {
    let _init_guard = zakura_test::init();
    let network = network();
    let empty_dir = TempDir::new().unwrap();
    let empty = open_db(&network, &empty_dir);
    let (mut chain, h) = chain_for_bundles(&network, &empty);
    let (bundle, coins) = bundle_records(&chain, &empty, h, 0xb8);
    let reason = |r: Result<BlockTransition, TransitionError>| match r {
        Err(TransitionError::Rejected(_, reject)) => {
            assert_eq!(reject.misbehavior_score(), 100);
            Some(reject.reason)
        }
        Ok(_) => None,
        Err(other) => panic!("a node fault: {other:?}"),
    };

    // Twice in one block.
    let twice = (
        Height(h),
        hash_at(h, 3),
        block_of(vec![bundle.clone(), bundle.clone()]),
    );
    assert_eq!(
        reason(transition(&network, &empty, &chain, &coins, &twice, true)),
        Some("bad-yugen-bundle-duplicate")
    );

    // Mined once, its deposit skipped (the coins are not there yet).
    let first = (Height(h), hash_at(h, 3), block_of(vec![bundle.clone()]));
    let mined = transition(
        &network,
        &empty,
        &chain,
        &TestCoins::default(),
        &first,
        true,
    )
    .expect("the other transfers apply");
    assert!(mined.bundles[0].applied.contains(&false));
    let delta = YugenDelta(mined.yugen.map(Arc::new), Arc::new(mined.bundles));
    chain.update_chain_tip_with(&delta).expect("pushes");

    // The copy in the next block, where its deposit could now apply: refused.
    let copy = (
        Height(h + 1),
        hash_at(h + 1, 3),
        block_of(vec![bundle.clone()]),
    );
    assert_eq!(
        reason(transition(&network, &empty, &chain, &coins, &copy, true)),
        Some("bad-yugen-bundle-duplicate")
    );
    // The finalized write path (total) applies nothing of it.
    let total = transition(&network, &empty, &chain, &coins, &copy, false).expect("total");
    assert!(total.bundles.is_empty());
    assert_eq!(total.skipped.len(), 1);

    // The first copy leaves the chain: the bundle may be mined again.
    chain.revert_chain_with(&delta, RevertPosition::Tip);
    assert_eq!(
        reason(transition(&network, &empty, &chain, &coins, &first, true)),
        None
    );
}

/// A chain view that counts the block records read.
struct CountingView<'a>(ChainYugenView<'a>, std::cell::Cell<usize>);

impl kogany_yugen::state::PoolRead for CountingView<'_> {
    fn nullifier_height(&self, nf: &kogany_yugen::state::Nullifier) -> Option<u32> {
        self.0.nullifier_height(nf)
    }
}

impl crate::service::finalized_state::yugen::YugenChainRead for CountingView<'_> {
    fn record(&self, height: Height) -> Option<kogany_yugen::state::BlockRecord> {
        self.1.set(self.1.get() + 1);
        self.0.block_record(height)
    }
}

/// Rule B1b's cost: the records of the window (at most 95, here the 40 blocks from the
/// activation height) are read once a block, at its first bundle, not once a bundle; a block
/// without a bundle reads none of them.
#[test]
fn rule_b1b_reads_its_window_once_a_block() {
    let _init_guard = zakura_test::init();
    let network = network();
    let empty_dir = TempDir::new().unwrap();
    let empty = open_db(&network, &empty_dir);
    let (chain, h) = chain_for_bundles(&network, &empty);
    let (first, coins) = bundle_records(&chain, &empty, h, 0xb1);
    let (second, _) = bundle_records(&chain, &empty, h, 0xb2);
    let window = usize::try_from(h - ACTIVATION).unwrap();
    assert!(window <= 95);
    let reads = |txs: Vec<Arc<Transaction>>| {
        let block = block_of(txs);
        let view = CountingView(
            ChainYugenView {
                chain: &chain,
                db: &empty,
            },
            0.into(),
        );
        let parent = view.0.tip();
        let parent_root = parent
            .as_ref()
            .and_then(|p| view.0.block_record(Height(p.height)).map(|r| r.root_after));
        block_transition(
            &network,
            &view,
            &coins,
            parent.as_ref(),
            parent_root,
            &block,
            Height(h),
            hash_at(h, 3),
            &hashes(&block),
            true,
        )
        .expect("the block connects");
        view.1.get()
    };
    let none = reads(vec![leaf("leaf-plain", 900, h)]);
    let one = reads(vec![first.clone()]);
    let two = reads(vec![first, second]);
    assert!(none < window, "{none}");
    assert!(one >= window && one < window + 8, "{one}");
    assert!(two - one < 8, "{one} {two}");
}

/// ycash6 addendum A-3b: the mempool's sweep after a block connects reads the pool state
/// after that block, not its parent's. The mempool asks the state for the stale transactions
/// (`ReadRequest::YugenStale`, answered by `stale_in_pool` over the best chain, which is
/// `stale_over` with the pool balance and the next height of that chain's tip): over the
/// chain with the new block, a pooled copy of a leaf the block mined is stale (its nullifiers
/// are spent) and a pooled deposit that fitted the cap before the block no longer does; over
/// the parent chain neither is.
#[test]
fn the_sweep_after_a_block_reads_the_state_after_it() {
    use crate::service::yugen::stale_over;
    let _init_guard = zakura_test::init();
    let deposit = -delta_of(&leaf("leaf-deposit", 1, ACTIVATION + 1));
    // Room for one of the vector's leaf deposits, not for two.
    let network = Network::new_regtest(RegtestParameters {
        activation_heights: ConfiguredActivationHeights {
            vault: Some(16),
            yugen: Some(ACTIVATION),
            overwinter: Some(1),
            sapling: Some(1),
            blossom: Some(1),
            heartwood: Some(1),
            canopy: Some(1),
            ..Default::default()
        },
        yugen_test_value_cap: Some(vec![(0, deposit + deposit / 2)]),
        ..Default::default()
    });
    let dir = TempDir::new().unwrap();
    let db = open_db(&network, &dir);
    let mut chain = empty_chain(&network);
    for h in ACTIVATION - 1..ACTIVATION + 20 {
        push(
            &network,
            &db,
            &mut chain,
            &(Height(h), hash_at(h, 1), block_of(Vec::new())),
        );
    }
    let h = ACTIVATION + 20;
    let (mined, pooled) = (
        leaf("leaf-deposit", 1, h + 1),
        leaf("leaf-deposit", 2, h + 1),
    );
    // `stale_in_pool` over a chain: the pool balance and the next height are its tip's.
    let sweep = |chain: &Chain| -> Vec<bool> {
        let view = ChainYugenView { chain, db: &db };
        let tip = view.tip().expect("a pool tip");
        [&mined, &pooled]
            .iter()
            .map(|tx| {
                stale_over(
                    &network,
                    &view,
                    &NoCoins,
                    tip.balance,
                    Height(tip.height + 1),
                    None,
                    tx,
                )
            })
            .collect()
    };
    assert_eq!(sweep(&chain), [false, false], "before the block");

    // The block at `h` mines one of them.
    let mut block_tx = (*leaf("leaf-deposit", 1, h)).clone();
    if let (
        Transaction::V4 {
            yugen: Some(field), ..
        },
        Some(pooled_field),
    ) = (&mut block_tx, mined.yugen())
    {
        // The same nullifiers as the pooled copy.
        field.transfer = pooled_field.transfer.clone();
    }
    push(
        &network,
        &db,
        &mut chain,
        &(Height(h), hash_at(h, 1), block_of(vec![Arc::new(block_tx)])),
    );
    assert_eq!(
        sweep(&chain),
        [true, true],
        "the spent nullifiers and the filled cap"
    );
}

/// kogany (beta6.1): the finalized write path keeps every Yugen block's proof sidecar in
/// `yugen_proofs`, keyed by block hash, and serves it back with the block, so a node re-reads a
/// finalized Yugen block's proofs from its own database (a rollback into the non-finalized
/// window, a block served to a peer). A block without a sidecar stores nothing.
#[test]
fn the_finalized_write_path_keeps_each_block_proof_sidecar() {
    use zakura_chain::block::{YugenProofEntry, YugenSidecar};

    let _init_guard = zakura_test::init();
    let network = network();
    let fin_dir = TempDir::new().unwrap();
    let fin = open_db(&network, &fin_dir);
    let mut stored = 0;
    for (height, hash, block) in corpus(ACTIVATION - 3, ACTIVATION + 12, 1) {
        let sidecar = YugenSidecar {
            entries: block
                .transactions
                .iter()
                .map(|tx| YugenProofEntry {
                    txid: tx.hash(),
                    proofs: vec![vec![0xa0 ^ height.0 as u8; 40], vec![0xb0; 41]],
                })
                .collect(),
        };
        let mut with_proofs = (*block).clone();
        with_proofs.yugen_proofs = sidecar.clone();
        write(&fin, &network, &(height, hash, Arc::new(with_proofs)));
        if height.0 < ACTIVATION || sidecar.is_empty() {
            assert!(fin.yugen_sidecar(hash).is_empty(), "nothing at {height:?}");
        } else {
            assert_eq!(
                fin.yugen_sidecar(hash),
                sidecar,
                "the sidecar at {height:?}"
            );
            stored += 1;
        }
    }
    assert!(stored > 0, "the corpus has blocks with sidecars");
}

//! IN-11: a state that a build without the forms wrote (6.25.0-beta6 reads both forms as
//! ordinary scripts, as a build here with the switches off does) ends, after one open with the
//! forms built, with the rows and pools of a state that synced with them from genesis.

use std::{path::Path, sync::Arc};

use tempfile::TempDir;
use zakura_chain::{
    block::{genesis::regtest_genesis_block, Block, Height},
    parameters::{testnet::ConfiguredActivationHeights, Network, PqFeature},
    transparent::{self, pq_multisig::force_pq_forms_built},
};

use crate::{
    config::Config,
    service::finalized_state::{
        disk_db::WriteDisk, disk_format::RawBytes, FinalizedState, ZakuraDb, PRUNING_METADATA,
    },
    tests::FakeChainHelper,
};

const ALL: fn(PqFeature) -> bool = |_| true;
/// A build without the forms (as 6.25.0-beta6): this build has them, so the old binary is this
/// stand-in.
const OFF: fn(PqFeature) -> bool = |f| !matches!(f, PqFeature::Bonsai | PqFeature::Multisig);

fn network() -> Network {
    Network::new_regtest(ConfiguredActivationHeights::default().into())
}

fn form(n: u8, op: u8, fill: u8) -> transparent::Script {
    let mut s = vec![32];
    s.extend_from_slice(&[fill; 32]);
    s.extend_from_slice(&[n, op]);
    transparent::Script::new(&s)
}

/// Bonsai key A, multisig policy B.
fn bonsai() -> transparent::Script {
    form(0x53, 0xc2, 0xa1)
}
fn multisig() -> transparent::Script {
    form(0x52, 0xc3, 0xb2)
}

/// The script block `i`'s coinbase pays: Bonsai key A in 2 and 6 (two coins of one address),
/// the multisig policy B in 3 and 7, its ordinary script otherwise.
fn script_of(i: usize) -> Option<transparent::Script> {
    match i {
        2 | 6 | 9 => Some(bonsai()),
        3 | 7 => Some(multisig()),
        _ => None,
    }
}

/// The tip of the test chain.
const TIP: usize = 8;

/// Commits the chain's blocks `range` (genesis, then fake children whose commitment is the
/// state's history root, so the chain is the same in every state).
fn commit(state: &mut FinalizedState, blocks: &mut Vec<Arc<Block>>, range: std::ops::Range<usize>) {
    for i in range {
        let block = if i == 0 {
            regtest_genesis_block()
        } else {
            let mut child = blocks[i - 1].make_fake_child();
            let commitment = state
                .db
                .history_tree()
                .hash()
                .map_or([0; 32], <[u8; 32]>::from);
            let b = Arc::make_mut(&mut child);
            Arc::make_mut(&mut b.header).commitment_bytes = commitment.into();
            let ordinary = blocks[0].transactions[0].outputs()[0].lock_script.clone();
            let output = &mut Arc::make_mut(&mut b.transactions[0]).outputs_mut()[0];
            output.lock_script = script_of(i).unwrap_or(ordinary);
            output.value = zakura_chain::amount::Amount::try_from(1_000 * i as i64).unwrap();
            child
        };
        blocks.truncate(i);
        blocks.push(block.clone());
        state
            .commit_finalized_direct(block.into(), None, None, "form rows test")
            .expect("the block commits");
    }
}

fn config_at(dir: &Path) -> Config {
    Config {
        cache_dir: dir.to_path_buf(),
        ephemeral: false,
        ..Config::default()
    }
}

fn open(config: &Config) -> FinalizedState {
    FinalizedState::new_with_debug_without_storage_validation(config, &network(), false, false)
        .expect("the state opens")
}

/// Every row of the families the pass writes, and the pools of every height.
fn digest(db: &ZakuraDb) -> Vec<(String, Vec<u8>, Vec<u8>)> {
    let mut rows = Vec::new();
    for name in [
        "utxo_loc_by_transparent_addr_loc",
        "tx_loc_by_transparent_addr_loc",
        "balance_by_transparent_addr",
        "utxo_by_out_loc",
        PRUNING_METADATA,
    ] {
        let cf = db.db.cf_handle(name).unwrap();
        for (k, v) in db
            .db
            .zs_forward_range_iter::<_, RawBytes, RawBytes, _>(&cf, ..)
        {
            rows.push((
                name.to_string(),
                k.raw_bytes().clone(),
                v.raw_bytes().clone(),
            ));
        }
    }
    let tip = db.finalized_tip_height().unwrap();
    for h in 0..=tip.0 {
        let pools = db.transparent_pools_at(Height(h)).map(|r| r.to_bytes());
        rows.push((
            "pools".into(),
            h.to_be_bytes().to_vec(),
            pools.unwrap_or_default(),
        ));
    }
    rows
}

/// A fresh sync with the forms built: the reference.
fn fresh() -> (TempDir, Vec<(String, Vec<u8>, Vec<u8>)>) {
    force_pq_forms_built(Some(ALL));
    let dir = TempDir::new().unwrap();
    let mut state = open(&config_at(dir.path()));
    commit(&mut state, &mut Vec::new(), 0..TIP + 1);
    let d = digest(&state.db);
    force_pq_forms_built(Some(OFF));
    (dir, d)
}

/// Criterion 2: a new block's Bonsai and multisig outputs are indexed like Falcon and SLH-DSA:
/// rows under their address, the balance of both coins, and their own pool amounts.
#[test]
fn new_block_outputs_of_both_forms_are_indexed() {
    let _init_guard = zakura_test::init();
    force_pq_forms_built(Some(OFF));
    force_pq_forms_built(Some(ALL));
    let mut blocks = Vec::new();
    let net = network();
    let dir = TempDir::new().unwrap();
    let mut state = open(&config_at(dir.path()));
    commit(&mut state, &mut blocks, 0..TIP + 1);
    let db = &state.db;
    let value = |i: usize| i64::from(blocks[i].transactions[0].outputs()[0].value());
    for (script, coins) in [(bonsai(), [2, 6]), (multisig(), [3, 7])] {
        let address = transparent::Output {
            value: blocks[2].transactions[0].outputs()[0].value(),
            lock_script: script,
        }
        .address(&net)
        .expect("indexed where built");
        let balance = db
            .address_balance_location(&address)
            .expect("a balance row");
        assert_eq!(
            i64::from(balance.balance()),
            value(coins[0]) + value(coins[1])
        );
        let rows = db.address_utxo_locations(balance.address_location());
        assert_eq!(
            rows.len(),
            2,
            "{balance:?} {rows:?} {:?}",
            blocks[2].transactions[0].outputs()
        );
    }
    let pools = db.transparent_pools_at(Height(TIP as u32)).expect("pools");
    assert_eq!(pools.pq3, value(2) + value(6));
    assert_eq!(pools.multisig, value(3) + value(7));
    assert_eq!(
        db.form_rows_marker().map(|m| (m.height, m.forms)),
        Some((Height(TIP as u32), 3))
    );
    force_pq_forms_built(Some(OFF));
}

/// Criterion 3: written without the forms (as beta6), opened with them: equal to a fresh sync,
/// rows and pools; the second open is a no-op. Also beta7, then beta6, then beta7.
#[test]
fn an_updated_state_equals_a_fresh_sync() {
    let _init_guard = zakura_test::init();
    force_pq_forms_built(Some(OFF));
    let (_fresh_dir, want) = fresh();

    for built_until in [0usize, 4] {
        let dir = TempDir::new().unwrap();
        let config = config_at(dir.path());
        {
            force_pq_forms_built(Some(ALL));
            let mut state = open(&config);
            let mut blocks = Vec::new();
            commit(&mut state, &mut blocks, 0..built_until);
            force_pq_forms_built(Some(OFF));
            commit(&mut state, &mut blocks, built_until..TIP + 1);
            assert_eq!(state.db.add_pre_update_form_rows(), Ok(Default::default()));
            assert_ne!(digest(&state.db), want, "the old binary left rows out");
        }
        force_pq_forms_built(Some(ALL));
        {
            let state = open(&config);
            assert_eq!(
                digest(&state.db),
                want,
                "after the pass, from {built_until}"
            );
        }
        let state = open(&config);
        assert_eq!(state.db.add_pre_update_form_rows(), Ok(Default::default()));
        assert_eq!(digest(&state.db), want, "the second open changes nothing");
        force_pq_forms_built(Some(OFF));
    }
}

/// REJECTED: a marker above the tip is not trusted; the pass starts from the beginning.
#[test]
fn a_marker_above_the_tip_is_not_trusted() {
    let _init_guard = zakura_test::init();
    force_pq_forms_built(Some(OFF));
    let (_fresh_dir, want) = fresh();
    let dir = TempDir::new().unwrap();
    let config = config_at(dir.path());
    {
        let mut state = open(&config);
        commit(&mut state, &mut Vec::new(), 0..TIP + 1);
        force_pq_forms_built(Some(ALL));
        let mut batch = crate::service::finalized_state::DiskWriteBatch::new();
        batch.prepare_form_rows_marker_batch(&state.db, Height(100));
        state.db.write_batch(batch).unwrap();
        force_pq_forms_built(Some(OFF));
    }
    force_pq_forms_built(Some(ALL));
    let state = open(&config);
    assert_eq!(digest(&state.db), want);
    force_pq_forms_built(Some(OFF));
}

/// The next block after `blocks`' tip, whose second transaction spends output 0 of the coinbase
/// of each block in `spends` to an ordinary script.
fn spending_block(state: &FinalizedState, blocks: &[Arc<Block>], spends: &[usize]) -> Arc<Block> {
    spending_block_to(state, blocks, spends, None)
}

/// [`spending_block`], paying to `to` instead of the ordinary script where given.
fn spending_block_to(
    state: &FinalizedState,
    blocks: &[Arc<Block>],
    spends: &[usize],
    to: Option<transparent::Script>,
) -> Arc<Block> {
    let mut child = blocks.last().unwrap().make_fake_child();
    let commitment = state
        .db
        .history_tree()
        .hash()
        .map_or([0; 32], <[u8; 32]>::from);
    let b = Arc::make_mut(&mut child);
    Arc::make_mut(&mut b.header).commitment_bytes = commitment.into();
    let ordinary = blocks[0].transactions[0].outputs()[0].lock_script.clone();
    let mut spend = (*blocks[1].transactions[0]).clone();
    *spend.inputs_mut() = spends
        .iter()
        .map(|&i| transparent::Input::PrevOut {
            outpoint: transparent::OutPoint {
                hash: blocks[i].transactions[0].hash(),
                index: 0,
            },
            unlock_script: transparent::Script::new(&[]),
            sequence: u32::MAX,
        })
        .collect();
    *spend.outputs_mut() = spends
        .iter()
        .map(|&i| transparent::Output {
            value: blocks[i].transactions[0].outputs()[0].value(),
            lock_script: to.clone().unwrap_or_else(|| ordinary.clone()),
        })
        .collect();
    b.transactions.push(Arc::new(spend));
    child
}

/// Step 4 alone (the pass did not run: the state was opened without the forms): blocks spending a
/// coin of each form without a row commit, the addresses are not debited, the coins leave the
/// coin set, and the node does not stop.
#[test]
fn spending_a_coin_without_a_row_does_not_stop_the_node() {
    let _init_guard = zakura_test::init();
    force_pq_forms_built(Some(OFF));
    let net = network();
    let dir = TempDir::new().unwrap();
    let mut state = open(&config_at(dir.path()));
    let mut blocks = Vec::new();
    commit(&mut state, &mut blocks, 0..TIP + 1);

    force_pq_forms_built(Some(ALL));
    let block = spending_block(&state, &blocks, &[2, 3]);
    state
        .commit_finalized_direct(block.into(), None, None, "form rows test")
        .expect("a spend of a coin without a row commits");
    for (i, script) in [(2, bonsai()), (3, multisig())] {
        let address = transparent::Output {
            value: blocks[i].transactions[0].outputs()[0].value(),
            lock_script: script,
        }
        .address(&net)
        .expect("indexed where built");
        assert_eq!(state.db.address_balance_location(&address), None);
        let outpoint = transparent::OutPoint {
            hash: blocks[i].transactions[0].hash(),
            index: 0,
        };
        assert_eq!(state.db.utxo(&outpoint).map(|u| u.utxo.output), None);
    }
    force_pq_forms_built(Some(OFF));
}

/// Counts the warnings logged on this thread.
struct Warnings(Arc<std::sync::atomic::AtomicUsize>);

impl tracing::Subscriber for Warnings {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        if *event.metadata().level() == tracing::Level::WARN {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// Step 2 on a pruned node: the blocks of the outputs are gone, so the amounts move in the tip's
/// pool row only, the lower rows stay, and a warning is logged.
#[test]
fn a_pruned_node_moves_the_pools_of_the_tip_only() {
    let _init_guard = zakura_test::init();
    force_pq_forms_built(Some(OFF));
    let dir = TempDir::new().unwrap();
    let mut state = open(&config_at(dir.path()));
    let mut blocks = Vec::new();
    commit(&mut state, &mut blocks, 0..TIP + 1);
    let mut batch = crate::service::finalized_state::DiskWriteBatch::new();
    let pruning_metadata = state.db.db.cf_handle(PRUNING_METADATA).unwrap();
    batch.zs_insert(&pruning_metadata, (), Height(5));
    state.db.write_batch(batch).unwrap();
    let below: Vec<_> = (0..TIP as u32)
        .map(|h| {
            state
                .db
                .transparent_pools_at(Height(h))
                .map(|r| r.to_bytes())
        })
        .collect();
    let tip_before = state.db.transparent_pools_at(Height(TIP as u32)).unwrap();

    force_pq_forms_built(Some(ALL));
    let warnings = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let pass = tracing::subscriber::with_default(Warnings(warnings.clone()), || {
        state.db.add_pre_update_form_rows()
    })
    .expect("the pass runs");
    force_pq_forms_built(Some(OFF));

    let value = |i: usize| i64::from(blocks[i].transactions[0].outputs()[0].value());
    assert!(pass.pools_at_tip_only);
    assert_eq!(pass.outputs, 4);
    assert!(
        warnings.load(std::sync::atomic::Ordering::SeqCst) >= 1,
        "a warning is logged"
    );
    let tip = state.db.transparent_pools_at(Height(TIP as u32)).unwrap();
    assert_eq!(tip.pq3, tip_before.pq3 + value(2) + value(6));
    assert_eq!(tip.multisig, tip_before.multisig + value(3) + value(7));
    let below_after: Vec<_> = (0..TIP as u32)
        .map(|h| {
            state
                .db
                .transparent_pools_at(Height(h))
                .map(|r| r.to_bytes())
        })
        .collect();
    assert_eq!(below_after, below, "the rows below the tip stay");
}

/// The digest without the marker of step 3.
fn digest_without_marker(db: &ZakuraDb) -> Vec<(String, Vec<u8>, Vec<u8>)> {
    digest(db)
        .into_iter()
        .filter(|(_, key, _)| !key.starts_with(b"ycash_pq_form_rows"))
        .collect()
}

/// Step 4 before finalization: a non-finalized block spends a finalized Bonsai coin without a
/// row; the address's balance read counts only its indexed coin, as after finalization.
#[test]
fn a_chain_spend_of_a_coin_without_a_row_leaves_the_balance_right() {
    use crate::service::non_finalized_state::Chain;
    use zakura_chain::block::Height as H;

    let _init_guard = zakura_test::init();
    force_pq_forms_built(Some(OFF));
    let net = network();
    let dir = TempDir::new().unwrap();
    let mut state = open(&config_at(dir.path()));
    let mut blocks = Vec::new();
    commit(&mut state, &mut blocks, 0..TIP + 1);
    force_pq_forms_built(Some(ALL));
    // Block 9 pays the same Bonsai address, indexed: the address has a balance row.
    commit(&mut state, &mut blocks, TIP + 1..TIP + 2);
    let address = transparent::Output {
        value: blocks[2].transactions[0].outputs()[0].value(),
        lock_script: bonsai(),
    }
    .address(&net)
    .unwrap();
    let indexed = blocks[9].transactions[0].outputs()[0].value();

    let block = spending_block(&state, &blocks, &[2]);
    let outpoint = transparent::OutPoint {
        hash: blocks[2].transactions[0].hash(),
        index: 0,
    };
    let spent = std::collections::HashMap::from([(outpoint, state.db.utxo(&outpoint).unwrap())]);
    // A non-finalized block holds v4 transactions only.
    let mut block = block;
    for tx in &mut Arc::make_mut(&mut block).transactions {
        *tx = Arc::new(zakura_chain::transaction::Transaction::V4 {
            inputs: tx.inputs().to_vec(),
            outputs: tx.outputs().to_vec(),
            lock_time: zakura_chain::transaction::LockTime::unlocked(),
            expiry_height: H(0),
            joinsplit_data: None,
            sapling_shielded_data: None,
            yugen: None,
        });
    }
    let contextual = crate::ContextuallyVerifiedBlock::with_block_and_spent_utxos(
        &net,
        crate::arbitrary::Prepare::prepare(block),
        spent,
    )
    .unwrap();
    // The chain indexes a block on a rayon thread: one worker, with the forms forced there too.
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .unwrap();
    let history = state.db.history_tree();
    let pools = state.db.finalized_value_pool();
    let chain = pool.install(|| {
        force_pq_forms_built(Some(ALL));
        Chain::new(
            &net,
            H(TIP as u32 + 1),
            Default::default(),
            Default::default(),
            Default::default(),
            Default::default(),
            history,
            pools,
        )
        .push(contextual)
        .expect("the block joins the chain")
    });

    let (balance, _) = crate::service::read::transparent_balance(
        Some(Arc::new(chain)),
        &state.db,
        std::collections::HashSet::from([address]),
    )
    .expect("the balance reads");
    // The chain block's coinbase pays the address as block 9 did; the spent coin is not debited.
    assert_eq!(balance, (indexed + indexed).unwrap());
    force_pq_forms_built(Some(OFF));
}

/// Step 4 in an offline rollback: a transaction spends a Bonsai coin without a row and pays the
/// same address; rolling back across it gives the state before it.
#[test]
fn a_rollback_across_a_spend_without_a_row_that_pays_the_same_address() {
    let _init_guard = zakura_test::init();
    force_pq_forms_built(Some(OFF));
    let dir = TempDir::new().unwrap();
    let config = config_at(dir.path());
    let before;
    {
        let mut state = open(&config);
        let mut blocks = Vec::new();
        commit(&mut state, &mut blocks, 0..TIP + 1);
        before = digest_without_marker(&state.db);
        force_pq_forms_built(Some(ALL));
        let block = spending_block_to(&state, &blocks, &[2], Some(bonsai()));
        state
            .commit_finalized_direct(block.into(), None, None, "form rows test")
            .expect("the spend commits");
        assert_ne!(digest_without_marker(&state.db), before);
        // The shutdown check expects the rows the pass would add; it reads without the forms.
        force_pq_forms_built(Some(OFF));
    }
    force_pq_forms_built(Some(ALL));
    crate::rollback_finalized_state(
        config.clone(),
        &network(),
        crate::RollbackFinalizedStateOptions {
            target_height: Height(TIP as u32),
            keep_rolled_back_blocks: false,
            max_checkpoint_height: None,
        },
    )
    .expect("the rollback runs");
    force_pq_forms_built(Some(OFF));
    let state = open(&config);
    assert_eq!(digest_without_marker(&state.db), before);
}

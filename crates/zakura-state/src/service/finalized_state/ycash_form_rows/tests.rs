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
    service::finalized_state::{disk_format::RawBytes, FinalizedState, ZakuraDb, PRUNING_METADATA},
    tests::FakeChainHelper,
};

const ALL: fn(PqFeature) -> bool = |_| true;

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
        2 | 6 => Some(bonsai()),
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
    force_pq_forms_built(None);
    (dir, d)
}

/// Criterion 2: a new block's Bonsai and multisig outputs are indexed like Falcon and SLH-DSA:
/// rows under their address, the balance of both coins, and their own pool amounts.
#[test]
fn new_block_outputs_of_both_forms_are_indexed() {
    let _init_guard = zakura_test::init();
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
    force_pq_forms_built(None);
}

/// Criterion 3: written without the forms (as beta6), opened with them: equal to a fresh sync,
/// rows and pools; the second open is a no-op. Also beta7, then beta6, then beta7.
#[test]
fn an_updated_state_equals_a_fresh_sync() {
    let _init_guard = zakura_test::init();
    let (_fresh_dir, want) = fresh();

    for built_until in [0usize, 4] {
        let dir = TempDir::new().unwrap();
        let config = config_at(dir.path());
        {
            force_pq_forms_built(Some(ALL));
            let mut state = open(&config);
            let mut blocks = Vec::new();
            commit(&mut state, &mut blocks, 0..built_until);
            force_pq_forms_built(None);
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
        force_pq_forms_built(None);
    }
}

/// REJECTED: a marker above the tip is not trusted; the pass starts from the beginning.
#[test]
fn a_marker_above_the_tip_is_not_trusted() {
    let _init_guard = zakura_test::init();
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
        force_pq_forms_built(None);
    }
    force_pq_forms_built(Some(ALL));
    let state = open(&config);
    assert_eq!(digest(&state.db), want);
    force_pq_forms_built(None);
}

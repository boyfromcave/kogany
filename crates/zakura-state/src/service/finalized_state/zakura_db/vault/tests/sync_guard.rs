//! Guards that `NonFinalizedState` refuses a block when the relative lock-time, vault or YED check
//! fails. Each test changes one value in a block of the recorded vault chain; the border case
//! commits.
//!
//! Copyright (c) 2026 The Ycash developers. Distributed under the MIT software license.

use kogany_vault::{
    state::YED_TAG,
    template::{build_vault, parse_vault},
};
use kogany_yellowback::params::{regtest_params_with, BundleCarrier};
use zakura_chain::{
    block::genesis::regtest_genesis_block, parameters::testnet::RegtestParameters,
    transaction::Transaction,
};

use super::*;
use crate::{
    service::{finalized_state::yed::register_yed_params_for_test, NonFinalizedState},
    ValidateContextError,
};

/// The recorded chain, finalized up to the block below `next`.
struct Recorded {
    network: Network,
    state: FinalizedState,
    blocks: Vec<FixtureBlock>,
    next: Arc<Block>,
}

impl Recorded {
    /// With `yed`, YED judges every Vault block. Its set and delay are those of the first vault
    /// output of `next`, so the primitive's own checks accept that output with the tag of YED.
    fn below(next: u32, yed: bool) -> Self {
        let fixture = fixture(FIXTURES[0]);
        let network = Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
            overwinter: Some(1),
            sapling: Some(1),
            ycash: Some(1),
            blossom: Some(1),
            heartwood: Some(1),
            canopy: Some(1),
            vault: Some(fixture.params.activation_height.0),
            ..Default::default()
        }));
        register_vault_params_for_test(&network, fixture.params);
        let mut blocks = fixture.blocks;
        let position = blocks
            .iter()
            .position(|b| b.height == Height(next))
            .expect("a recorded height");
        let next = blocks[position].block.clone();
        blocks.truncate(position);
        if yed {
            let script = &next.transactions[1].outputs()[0].lock_script;
            let vault = parse_vault(script.as_raw_bytes()).expect("a vault output");
            let start = i32::try_from(fixture.params.activation_height.0).expect("a small height");
            let carrier = BundleCarrier::ScriptSig;
            let mut params = regtest_params_with(start, 0, 0, vault.set_id.0, 3, carrier, false);
            params.claim_delay = i32::try_from(vault.delay).expect("a small delay");
            register_yed_params_for_test(&network, params);
        }
        let mut state =
            FinalizedState::new(&Config::ephemeral(), &network).expect("the state opens");
        for block in std::iter::once(regtest_genesis_block())
            .chain(blocks.iter().map(|recorded| recorded.block.clone()))
        {
            state
                .commit_finalized_direct(block.into(), None, None, "sync_guard")
                .expect("the recorded block commits");
        }
        Recorded {
            network,
            state,
            blocks,
            next,
        }
    }

    /// The next block with its transaction `index` changed.
    fn next_with(&self, index: usize, change: impl FnOnce(&mut Transaction)) -> Arc<Block> {
        let mut block = (*self.next).clone();
        change(Arc::make_mut(&mut block.transactions[index]));
        let merkle_root = block.transactions.iter().collect();
        Arc::make_mut(&mut block.header).merkle_root = merkle_root;
        Arc::new(block)
    }

    /// Commits `block` on the finalized tip. A refusal leaves no chain behind.
    fn commit(&self, block: &Arc<Block>) -> Result<(), ValidateContextError> {
        let mut non_finalized = NonFinalizedState::new(&self.network);
        let result = non_finalized.commit_new_chain(block.clone().into(), &self.state.db);
        assert_eq!(non_finalized.chain_count(), usize::from(result.is_ok()));
        assert_eq!(
            non_finalized.any_chain_contains(&block.hash()),
            result.is_ok()
        );
        result
    }
}

/// BIP68: a coin of height `H` with a lock of `n` is spendable from `H + n` on.
#[test]
fn sync_guard_a_commit_refuses_an_unsatisfied_relative_lock() {
    const HEIGHT: u32 = 211;
    let _init_guard = zakura_test::init();
    let recorded = Recorded::below(HEIGHT, false);
    let spent = recorded.next.transactions[1].inputs()[0]
        .outpoint()
        .expect("a transparent spend");
    let coin_height = recorded
        .blocks
        .iter()
        .find(|b| b.tx_hashes.contains(&spent.hash))
        .expect("the chain created the coin")
        .height;
    let with_lock = |lock: u32| {
        recorded.next_with(1, |tx| match &mut tx.inputs_mut()[0] {
            transparent::Input::PrevOut { sequence, .. } => *sequence = lock,
            input => panic!("a transparent spend: {input:?}"),
        })
    };

    let age = HEIGHT - coin_height.0;
    assert_eq!(recorded.commit(&with_lock(age)), Ok(()));
    assert_eq!(
        recorded.commit(&with_lock(age + 1)),
        Err(ValidateContextError::UnsatisfiedSequenceLock {
            spend_height: Height(HEIGHT),
            min_spend_height: Height(HEIGHT + 1),
        })
    );
}

/// The recorded heartbeat commits; with one bit of its signature changed it does not.
#[test]
fn sync_guard_a_commit_refuses_a_vault_act_with_a_wrong_signature() {
    const HEIGHT: u32 = 210;
    let _init_guard = zakura_test::init();
    let recorded = Recorded::below(HEIGHT, false);
    let changed = recorded.next_with(1, |tx| {
        let output = &mut tx.outputs_mut()[0];
        let mut script = output.lock_script.as_raw_bytes().to_vec();
        assert_eq!(&script[2..6], b"YV\x01\x03", "a heartbeat");
        *script.last_mut().expect("a script") ^= 1;
        output.lock_script = transparent::Script::new(&script);
    });

    assert_eq!(recorded.commit(&recorded.next), Ok(()));
    assert_eq!(
        recorded.commit(&changed),
        Err(ValidateContextError::VaultRejected {
            reason: "bad-vault-act-sig".to_owned(),
            height: Height(HEIGHT),
            hash: changed.hash(),
        })
    );
}

/// The recorded vault output has the tag of no module. With the tag of YED, and the application
/// branch a YED vault has, the vault rules accept it, but it is a mint without a payload.
#[test]
fn sync_guard_a_commit_refuses_a_block_yed_judges_invalid() {
    const HEIGHT: u32 = 211;
    let _init_guard = zakura_test::init();
    let recorded = Recorded::below(HEIGHT, true);
    let block = recorded.next_with(1, |tx| {
        let output = &mut tx.outputs_mut()[0];
        let mut vault = parse_vault(output.lock_script.as_raw_bytes()).expect("a vault output");
        vault.tag = YED_TAG;
        vault.app_height = vault.owner_height;
        let script = build_vault(&vault).expect("parameters in range");
        output.lock_script = transparent::Script::new(&script);
    });

    assert_eq!(recorded.commit(&recorded.next), Ok(()));
    match recorded.commit(&block) {
        Err(ValidateContextError::YedRejected {
            reason,
            height,
            hash,
            ..
        }) => assert_eq!(
            (reason.as_str(), height, hash),
            (
                "bad-yellowback-yed-template-output",
                Height(HEIGHT),
                block.hash()
            )
        ),
        other => panic!("YED refuses the block: {other:?}"),
    }
}

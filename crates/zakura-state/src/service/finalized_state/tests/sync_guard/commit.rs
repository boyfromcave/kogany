//! Guards for Yugen bundles in the real commit path: `NonFinalizedState` refuses a block that fails
//! a bundle check, and a bundle's deposits and record outputs are in every address answer.
//!
//! Copyright (c) 2026 The Ycash developers. Distributed under the MIT software license.

use std::{collections::HashSet, sync::Arc};

use kogany_yellowback::state::{Change, TokenRecord, YedDelta, YedKey, YedRecord};
use kogany_yugen::{
    verify::{bundle::BundleInput, root::RootConfig, Outcome},
    yugen_ref::bundle::{deposit_sighash, Outpoint},
};
use ripemd::{Digest as _, Ripemd160};
use secp256k1::{Message, PublicKey, SecretKey};
use sha2::Sha256;
use zakura_chain::{
    amount::{Amount, NonNegative},
    block::{Block, Height, YugenProofEntry, YugenSidecar},
    parameters::NetworkUpgrade,
    transaction::{self, LockTime, Transaction},
    transparent::{self, Address, OutPoint},
    value_balance::ValueBalance,
};

use super::{bundle_over, yugen_chain};
use crate::{
    request::{ContextuallyVerifiedBlock, FinalizableBlock, Treestate},
    service::{
        check::yugen::block_yugen_delta,
        finalized_state::{zakura_db::yed::YedBlockEffect, DiskWriteBatch, FinalizedState},
        non_finalized_state::Chain,
        read,
    },
    transparent_pools::TransparentPools,
    CommitBlockError, Config, NonFinalizedState, SemanticallyVerifiedBlock, ValidateContextError,
};

/// The coins the bundle's deposit takes, and the record outputs the bundle creates.
const DEPOSIT_COINS: [i64; 2] = [3_999_000, 1_000];
const RECORD_OUTPUTS: [i64; 2] = [500_000, 400_000];

/// The height after the finalized activation block.
const NEXT: u32 = yugen_chain::ACTIVATION + 1;

fn amount(value: i64) -> Amount<NonNegative> {
    value.try_into().expect("an amount")
}

fn transparent_tx(
    inputs: Vec<transparent::Input>,
    outputs: Vec<transparent::Output>,
) -> Arc<Transaction> {
    Arc::new(Transaction::V4 {
        inputs,
        outputs,
        lock_time: LockTime::unlocked(),
        expiry_height: Height(0),
        joinsplit_data: None,
        sapling_shielded_data: None,
        yugen: None,
    })
}

/// A chain finalized up to the activation block, and a bundle that is valid on it.
struct Fixture {
    chain: yugen_chain::Chain,
    state: FinalizedState,
    public_key: PublicKey,
    depositor: Address,
    /// The deposit's coins, then a coin with the value of a coinbase.
    coins: [OutPoint; 3],
    bundle: Arc<Transaction>,
}

impl Fixture {
    fn new() -> Self {
        Self::with_config(&Config::ephemeral())
    }

    fn with_config(config: &Config) -> Self {
        let network = yugen_chain::network();
        let key = SecretKey::from_secret_bytes([0x3e; 32]).expect("a valid key");
        let public_key = PublicKey::from_secret_key(&key);
        let key_hash = Ripemd160::digest(Sha256::digest(public_key.serialize())).into();
        let depositor = Address::from_pub_key_hash(network.t_addr_kind(), key_hash);

        let mut chain = yugen_chain::Chain::new();
        // The non-finalized state takes no transactions older than version 4.
        let coinbase = &mut chain.template.transactions[0];
        *coinbase = transparent_tx(coinbase.inputs().to_vec(), coinbase.outputs().to_vec());
        chain.extend_to(2);
        let coinbase_value = i64::from(chain.blocks[2].transactions[0].outputs()[0].value);
        let funding = transparent_tx(
            vec![],
            [DEPOSIT_COINS[0], DEPOSIT_COINS[1], coinbase_value]
                .map(|value| transparent::Output::new(amount(value), depositor.script()))
                .to_vec(),
        );
        let coins = [0, 1, 2].map(|index| OutPoint {
            hash: funding.hash(),
            index,
        });
        chain.push(vec![funding], YugenSidecar::default());
        chain.extend_to(yugen_chain::ACTIVATION);
        let mut state = FinalizedState::new(config, &network).expect("the state opens");
        for block in &chain.blocks {
            state
                .commit_finalized_direct(block.clone().into(), None, None, "sync_guard")
                .expect("the block commits");
        }

        let mut bundle = bundle_over(&state.db, [coins[0], coins[1]]);
        sign_deposit(&mut bundle, &key, &public_key, &depositor);
        Fixture {
            chain,
            state,
            public_key,
            depositor,
            coins,
            bundle: Arc::new(bundle),
        }
    }

    fn record_output(&self, index: u32) -> OutPoint {
        OutPoint {
            hash: self.bundle.hash(),
            index,
        }
    }

    /// A transaction that moves `outpoint` to an output of the depositor, or to the fee.
    fn spend(&self, outpoint: OutPoint, to_depositor: Option<i64>) -> Arc<Transaction> {
        let input = transparent::Input::PrevOut {
            outpoint,
            unlock_script: transparent::Script::new(&[]),
            sequence: u32::MAX,
        };
        let output = |value| transparent::Output::new(amount(value), self.depositor.script());
        transparent_tx(vec![input], to_depositor.map(output).into_iter().collect())
    }

    /// Commits `block` on its parent.
    fn commit(
        &self,
        non_finalized: &mut NonFinalizedState,
        block: &Arc<Block>,
    ) -> Result<(), ValidateContextError> {
        let prepared = block.clone().into();
        if block.header.previous_block_hash == self.state.db.finalized_tip_hash() {
            non_finalized.commit_new_chain(prepared, &self.state.db)
        } else {
            non_finalized.commit_block(prepared, &self.state.db)
        }
    }

    /// Commits a block of `transactions` on the finalized tip.
    fn commit_next(&self, transactions: Vec<Arc<Transaction>>) -> Result<(), ValidateContextError> {
        let block = push(&mut self.chain.clone(), transactions);
        let mut non_finalized = NonFinalizedState::new(&yugen_chain::network());
        let result = self.commit(&mut non_finalized, &block);
        assert_eq!(
            non_finalized.any_chain_contains(&block.hash()),
            result.is_ok()
        );
        result
    }
}

/// Appends a block of `transactions`. The proofs of its bundles are not checked here: the semantic
/// verifier does that.
fn push(chain: &mut yugen_chain::Chain, transactions: Vec<Arc<Transaction>>) -> Arc<Block> {
    let entries = transactions
        .iter()
        .filter(|tx| tx.yugen().is_some())
        .map(|tx| YugenProofEntry {
            txid: tx.hash(),
            proofs: vec![vec![1; 40], vec![2; 40]],
        })
        .collect();
    chain.push(transactions, YugenSidecar { entries })
}

/// Signs every deposit input of `bundle`, mined at [`NEXT`] or later, with `key`. The inputs show
/// `public_key`, the depositor's.
fn sign_deposit(
    bundle: &mut Transaction,
    key: &SecretKey,
    public_key: &PublicKey,
    depositor: &Address,
) {
    // The network byte of regtest.
    const NETWORK: u8 = 2;
    let network = yugen_chain::network();
    let branch_id = NetworkUpgrade::current(&network, Height(NEXT))
        .branch_id_on(&network)
        .map(u32::from)
        .expect("Yugen has a branch ID");
    let Transaction::V4 {
        yugen: Some(field), ..
    } = bundle
    else {
        panic!("a Yugen transaction");
    };
    let input = BundleInput {
        bundle: field.transfer.clone(),
        height: NEXT,
        branch_id,
        network: NETWORK,
        activation: yugen_chain::ACTIVATION,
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
    let accept = match kogany_yugen::verify::bundle::verify(&input, &root, Default::default()) {
        Outcome::Accept(accept) => accept,
        other => panic!("the bundle is well formed: {other:?}"),
    };

    let script = depositor.script();
    let public_key = public_key.serialize();
    let mut decoded = kogany_yugen::bundle::decode(&field.transfer).expect("a bundle");
    for (record, transfer) in decoded.records.iter_mut().zip(&accept.transfers) {
        let prevouts: Vec<Outpoint> = record.vin.iter().map(|input| input.prevout).collect();
        for ((index, input), value) in (0..).zip(&mut record.vin).zip(DEPOSIT_COINS) {
            let sighash = deposit_sighash(
                branch_id,
                NETWORK,
                &transfer.transfer_hash,
                &prevouts,
                index,
                value.try_into().expect("a positive value"),
                script.as_raw_bytes(),
            );
            let mut signature = secp256k1::ecdsa::sign(Message::from_digest(sighash), key)
                .serialize_der()
                .to_vec();
            // SIGHASH_ALL.
            signature.push(1);
            input.script_sig = [&signature[..], &public_key[..]]
                .iter()
                .flat_map(|push| {
                    let length = u8::try_from(push.len()).expect("a direct push");
                    std::iter::once(length).chain(push.iter().copied())
                })
                .collect();
        }
    }
    field.transfer = decoded.encode();
}

/// What the address RPCs answer for one address.
#[derive(Debug, PartialEq)]
struct Answers {
    balance: i64,
    received: u64,
    /// Height, transaction, output index and value of every unspent output.
    unspent: Vec<(u32, transaction::Hash, u32, i64)>,
    transactions: Vec<transaction::Hash>,
}

fn answers(chain: &Arc<Chain>, state: &FinalizedState, address: Address) -> Answers {
    let addresses: HashSet<_> = [address].into();
    let (balance, received) =
        read::transparent_balance(Some(chain.clone()), &state.db, addresses.clone())
            .expect("the index is on");
    let network = yugen_chain::network();
    let utxos = read::address_utxos(&network, Some(chain), &state.db, addresses.clone())
        .expect("the index is on");
    let transactions = read::transparent_tx_ids(
        Some(chain),
        &state.db,
        addresses,
        Height(0)..=Height(NEXT + 10),
    )
    .expect("the index is on");
    Answers {
        balance: balance.into(),
        received,
        unspent: utxos
            .utxos()
            .map(|(_, txid, location, output)| {
                (
                    location.height().0,
                    *txid,
                    location.output_index().index(),
                    output.value.into(),
                )
            })
            .collect(),
        transactions: transactions.into_values().collect(),
    }
}

/// Deposits and record outputs are no transparent inputs or outputs of a transaction, so the
/// address index takes them from the bundle: when a block is committed, when a fork leaves it, and
/// until it is finalized.
#[test]
fn sync_guard_yugen_address_answers_count_deposits_and_record_outputs() {
    let _init_guard = zakura_test::init();
    let mut fixture = Fixture::new();
    let mut chain = fixture.chain.clone();
    let bundle_txid = fixture.bundle.hash();
    let from_first = fixture.spend(fixture.record_output(0), Some(450_000));
    let from_second = fixture.spend(fixture.record_output(1), Some(390_000));

    let blocks = [
        push(&mut chain, vec![]),
        // A later transaction of the block may spend a record output.
        push(&mut chain, vec![fixture.bundle.clone(), from_first.clone()]),
        push(&mut chain, vec![from_second.clone()]),
        push(&mut chain, vec![]),
        push(&mut chain, vec![]),
    ];
    let mut non_finalized = NonFinalizedState::new(&yugen_chain::network());
    let mut chains = Vec::new();
    for block in &blocks {
        fixture
            .commit(&mut non_finalized, block)
            .expect("the block is valid");
        chains.push(non_finalized.best_chain().expect("a chain").clone());
    }
    let [_, with_bundle, with_both_spent, _, last] = &chains[..] else {
        panic!("one chain a block");
    };

    let depositor = fixture.depositor;
    let coinbase_value = i64::from(blocks[0].transactions[0].outputs()[0].value);
    let funded: i64 = DEPOSIT_COINS.iter().sum();
    let record_address = |index: u32| {
        with_bundle
            .created_utxo(&fixture.record_output(index))
            .expect("the bundle creates the record output")
            .output
            .address(&yugen_chain::network())
            .expect("an address")
    };
    let (first, second) = (record_address(0), record_address(1));
    assert!(first != second && first != depositor && second != depositor);

    // The depositor has the third funding coin and what the record outputs paid.
    let before = answers(&chains[0], &fixture.state, depositor);
    assert_eq!(before.balance, funded + coinbase_value);
    assert_eq!(before.unspent.len(), 3);
    let after = answers(with_both_spent, &fixture.state, depositor);
    assert_eq!(after.balance, coinbase_value + 450_000 + 390_000);
    assert_eq!(
        i64::try_from(after.received),
        Ok(funded + coinbase_value + 450_000 + 390_000)
    );
    assert_eq!(
        after.unspent[1..],
        [
            (NEXT + 1, from_first.hash(), 0, 450_000),
            (NEXT + 2, from_second.hash(), 0, 390_000)
        ]
    );
    // The addresses of the record outputs, unspent and spent.
    assert_eq!(
        answers(with_bundle, &fixture.state, second),
        Answers {
            balance: RECORD_OUTPUTS[1],
            received: 400_000,
            unspent: vec![(NEXT + 1, bundle_txid, 1, RECORD_OUTPUTS[1])],
            transactions: vec![bundle_txid],
        }
    );
    for (address, received, spent_by) in [
        (first, 500_000, from_first.hash()),
        (second, 400_000, from_second.hash()),
    ] {
        assert_eq!(
            answers(with_both_spent, &fixture.state, address),
            Answers {
                balance: 0,
                received,
                unspent: vec![],
                transactions: vec![bundle_txid, spent_by],
            }
        );
    }

    // A fork undoes the blocks above it.
    for (block, chain) in blocks.iter().zip(&chains) {
        let fork = last.fork(block.hash()).expect("the block is in the chain");
        assert!(fork.eq_internal_state(chain));
    }

    // Finalizing the blocks changes no answer. The finalized rows of the depositor leave out the
    // bundle's transaction ID.
    let addresses = [depositor, first, second];
    let all = |chain: &Arc<Chain>, state: &FinalizedState| {
        addresses.map(|address| {
            let mut answers = answers(chain, state, address);
            if address == depositor {
                answers.transactions.retain(|txid| *txid != bundle_txid);
            }
            answers
        })
    };
    let expected = all(last, &fixture.state);
    for (block, chain) in blocks.iter().zip(&chains).take(blocks.len() - 1) {
        let finalizable = non_finalized.finalize();
        fixture
            .state
            .commit_finalized_direct(finalizable, None, None, "sync_guard")
            .expect("the block is finalized");
        assert_eq!(fixture.state.db.finalized_tip_hash(), block.hash());
        assert_eq!(
            fixture.state.db.finalized_value_pool(),
            chain.non_finalized_tip_with_value_balance().2
        );
        let rest = non_finalized.best_chain().expect("the tip is left");
        assert_eq!(all(rest, &fixture.state), expected);
    }
}

#[test]
fn sync_guard_yugen_a_commit_refuses_a_deposit_with_a_wrong_signature() {
    let _init_guard = zakura_test::init();
    let fixture = Fixture::new();
    assert_eq!(fixture.commit_next(vec![fixture.bundle.clone()]), Ok(()));

    let mut bundle = (*fixture.bundle).clone();
    let other_key = SecretKey::from_secret_bytes([0x3f; 32]).expect("a valid key");
    sign_deposit(
        &mut bundle,
        &other_key,
        &fixture.public_key,
        &fixture.depositor,
    );
    match fixture.commit_next(vec![Arc::new(bundle)]) {
        Err(ValidateContextError::YugenRejected { reason, height, .. }) => {
            assert_eq!(reason, "bad-yugen-bundle-deposit-script");
            assert_eq!(height, Height(NEXT));
        }
        other => panic!("the deposit's script refuses the block: {other:?}"),
    }
}

/// A record output is a coin from the bundle's place in the block on.
#[test]
fn sync_guard_yugen_a_commit_refuses_a_record_output_the_bundle_did_not_create() {
    let _init_guard = zakura_test::init();
    let fixture = Fixture::new();
    let after_bundle = |spend: Arc<Transaction>| vec![fixture.bundle.clone(), spend];

    let [last, missing] = [1, 2].map(|index| fixture.record_output(index));
    let spend_last = fixture.spend(last, Some(1));
    assert_eq!(
        fixture.commit_next(after_bundle(spend_last.clone())),
        Ok(())
    );
    match fixture.commit_next(after_bundle(fixture.spend(missing, Some(1)))) {
        Err(ValidateContextError::MissingTransparentOutput { outpoint, .. }) => {
            assert_eq!(outpoint, missing)
        }
        other => panic!("the output does not exist: {other:?}"),
    }
    assert_eq!(
        fixture.commit_next(vec![spend_last, fixture.bundle.clone()]),
        Err(ValidateContextError::EarlyTransparentSpend { outpoint: last })
    );
}

/// A deposit of a coin that a block of its own fork spent is skipped. Here the pool is empty
/// without it, so the block is refused for the bundle's withdrawal.
#[test]
fn sync_guard_yugen_a_commit_refuses_a_deposit_of_a_coin_the_fork_spent() {
    let _init_guard = zakura_test::init();
    let fixture = Fixture::new();
    // The block below the bundle spends one coin: another one, then one of the deposit's.
    for (coin, valid) in [(fixture.coins[2], true), (fixture.coins[0], false)] {
        let mut chain = fixture.chain.clone();
        let mut non_finalized = NonFinalizedState::new(&yugen_chain::network());
        let first = push(&mut chain, vec![fixture.spend(coin, Some(1))]);
        assert_eq!(fixture.commit(&mut non_finalized, &first), Ok(()));
        let second = push(&mut chain, vec![fixture.bundle.clone()]);
        let result = fixture.commit(&mut non_finalized, &second);
        if valid {
            assert_eq!(result, Ok(()));
            continue;
        }
        match result {
            Err(ValidateContextError::YugenRejected { reason, .. }) => {
                assert_eq!(reason, "bad-yugen-turnstile")
            }
            other => panic!("the coin is spent: {other:?}"),
        }
    }
}

/// The YED module's writes when it starts to track `coin`, here as a token.
fn track(coin: OutPoint) -> YedDelta {
    let outpoint = kogany_vault::OutPoint {
        txid: kogany_vault::Hash32(coin.hash.0),
        n: coin.index,
    };
    let token = TokenRecord {
        cents: 100,
        n_value: 1_000,
        script_pub_key: vec![0x51],
        height: 1,
    };
    let change = Change {
        before: None,
        after: Some(YedRecord::Token(token)),
    };
    YedDelta {
        changes: [(YedKey::Token(outpoint), change)].into(),
    }
}

/// A deposit of a coin the YED module tracks is skipped, as one of a spent coin is. The commit
/// reads what the module tracks at the block's parent: in its fork and in the finalized state.
#[test]
fn sync_guard_yugen_a_commit_refuses_a_deposit_of_a_coin_the_yed_module_tracks() {
    let _init_guard = zakura_test::init();
    let refused = |result: Result<(), ValidateContextError>| match result {
        Err(ValidateContextError::YugenRejected { reason, .. }) => {
            assert_eq!(reason, "bad-yugen-turnstile")
        }
        other => panic!("the module tracks the coin: {other:?}"),
    };
    let mut config = Config::ephemeral();
    config.yellowback.attestor_set = Some("07".repeat(32));
    // The module tracks another coin, then one of the deposit's.
    for (coin, valid) in [(2, true), (0, false)] {
        let mut fixture = Fixture::with_config(&config);
        let tracked = track(fixture.coins[coin]);

        // Tracked since a block of the fork.
        let mut chain = fixture.chain.clone();
        let mut non_finalized = NonFinalizedState::new(&yugen_chain::network());
        let first = push(&mut chain, vec![]);
        assert_eq!(fixture.commit(&mut non_finalized, &first), Ok(()));
        let second = push(&mut chain, vec![fixture.bundle.clone()]);
        let mut fork = non_finalized
            .best_chain()
            .expect("a chain")
            .as_ref()
            .clone();
        fork.yed_overlay.push(&tracked);
        let db = &fixture.state.db;
        let result = block_yugen_delta(&db.network(), &fork, db, &second.into()).map(|_| ());
        if valid {
            assert_eq!(result, Ok(()));
        } else {
            refused(result);
        }

        // Tracked since a finalized block.
        let effect = YedBlockEffect {
            evaluated: true,
            delta: tracked,
            invalid: None,
        };
        let (height, hash) = db.tip().expect("a tip");
        let mut batch = DiskWriteBatch::new();
        batch.prepare_yed_effect_batch(db, height, hash, &effect);
        db.write_batch(batch).expect("the token is written");
        let result = fixture.commit_next(vec![fixture.bundle.clone()]);
        if valid {
            assert_eq!(result, Ok(()));
        } else {
            refused(result);
        }

        // The finalized writer: a checkpoint block commits, without the refused transfer.
        let block = push(&mut fixture.chain.clone(), vec![fixture.bundle.clone()]);
        fixture
            .state
            .commit_finalized_direct(block.into(), None, None, "sync_guard")
            .expect("a checkpoint block commits");
        let db = &fixture.state.db;
        assert_eq!(db.finalized_tip_height(), Some(Height(NEXT)));
        assert_eq!(db.utxo(&fixture.coins[0]).is_none(), valid);
        assert_eq!(db.utxo(&fixture.record_output(0)).is_some(), valid);
    }
}

/// The finalized transparent pools by type lose a deposit's coins and gain the record outputs.
#[test]
fn sync_guard_yugen_the_transparent_pools_count_a_bundles_coins() {
    let _init_guard = zakura_test::init();
    let mut fixture = Fixture::new();
    let block = push(&mut fixture.chain.clone(), vec![fixture.bundle.clone()]);
    let coinbase = i64::from(block.transactions[0].outputs()[0].value);
    fixture
        .state
        .commit_finalized_direct(block.into(), None, None, "sync_guard")
        .expect("the bundle is written");
    let pools = |height| {
        let pools = fixture.state.db.transparent_pools_at(Height(height));
        pools.expect("the pools are monitored")
    };
    let before = pools(NEXT - 1);
    let moved = RECORD_OUTPUTS.iter().sum::<i64>() - DEPOSIT_COINS.iter().sum::<i64>();
    // None of these coins belongs to a type the pools count apart.
    let expected = TransparentPools {
        transparent: before.transparent + coinbase + moved,
        ..before
    };
    assert_eq!(pools(NEXT), expected);
}

/// The transparent pool pays for a deposit and receives the record outputs. The block's other
/// transactions leave the pool as it is.
#[test]
fn sync_guard_yugen_a_commit_refuses_a_deposit_the_transparent_pool_cannot_pay() {
    let _init_guard = zakura_test::init();
    let fixture = Fixture::new();
    let as_fee = fixture.spend(fixture.coins[2], None);
    let moved = DEPOSIT_COINS.iter().sum::<i64>() - RECORD_OUTPUTS.iter().sum::<i64>();
    let commit_with_pool = |pool: i64| {
        fixture
            .state
            .db
            .set_finalized_value_pool(ValueBalance::from_transparent_amount(amount(pool)));
        fixture.commit_next(vec![fixture.bundle.clone(), as_fee.clone()])
    };

    assert_eq!(commit_with_pool(moved), Ok(()));
    match commit_with_pool(moved - 1) {
        Err(ValidateContextError::AddValuePool {
            block_value_pool_change,
            height,
            ..
        }) => {
            assert_eq!(
                i64::from(block_value_pool_change.transparent_amount()),
                -moved
            );
            assert_eq!(height, Some(Height(NEXT)));
        }
        other => panic!("the transparent pool is too small: {other:?}"),
    }
}

/// A block that passed contextual validation is written whole or not at all. Only a checkpoint
/// block may leave out a transfer the finalized state refuses.
#[test]
fn sync_guard_yugen_a_validated_block_is_never_written_without_a_refused_transfer() {
    let _init_guard = zakura_test::init();
    let mut fixture = Fixture::new();
    let network = yugen_chain::network();
    let mut chain = fixture.chain.clone();
    let contextual = |block: &Arc<Block>, chain: &yugen_chain::Chain, state: &FinalizedState| {
        let block = SemanticallyVerifiedBlock::from(block.clone());
        let block =
            ContextuallyVerifiedBlock::with_block_and_spent_utxos(&network, block, [].into())
                .expect("the value balance is valid");
        let treestate = Treestate {
            note_commitment_trees: state.db.note_commitment_trees_for_tip().expect("trees"),
            history_tree: Arc::new(chain.history.clone()),
        };
        FinalizableBlock::new(block, treestate)
    };

    let first = push(&mut chain, vec![fixture.bundle.clone()]);
    let finalizable = contextual(&first, &chain, &fixture.state);
    fixture
        .state
        .commit_finalized_direct(finalizable, None, None, "sync_guard")
        .expect("the bundle is written");
    let pool = fixture.state.db.yugen_tip().expect("a Yugen tip");

    // The same bundle again.
    let again = push(&mut chain, vec![fixture.bundle.clone()]);
    let finalizable = contextual(&again, &chain, &fixture.state);
    let error = fixture
        .state
        .commit_finalized_direct(finalizable, None, None, "sync_guard")
        .expect_err("the finalized state refuses the bundle");
    match error.inner() {
        CommitBlockError::ValidateContextError(error) => match error.as_ref() {
            ValidateContextError::YugenNotAVerdict { reason, height, .. } => {
                assert!(
                    reason.starts_with("yugen-state-unavailable: the finalized state refuses"),
                    "{reason}"
                );
                assert_eq!(*height, Height(NEXT + 1));
            }
            other => panic!("not the pool state's refusal: {other:?}"),
        },
        other => panic!("not a contextual refusal: {other:?}"),
    }
    assert_eq!(fixture.state.db.finalized_tip_hash(), first.hash());
    assert_eq!(fixture.state.db.yugen_tip(), Some(pool.clone()));

    // From a checkpoint the block commits, without the transfer.
    fixture
        .state
        .commit_finalized_direct(again.clone().into(), None, None, "sync_guard")
        .expect("a checkpoint block commits");
    assert_eq!(fixture.state.db.finalized_tip_hash(), again.hash());
    let tip = fixture.state.db.yugen_tip().expect("a Yugen tip");
    assert_eq!(tip.balance, pool.balance);
}

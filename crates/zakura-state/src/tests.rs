//! Tests for the Zebra state service.

#![allow(clippy::unwrap_in_result)]

use std::{mem, sync::Arc};
use zakura_node_services::block_memory::BlockHandle;

use zakura_chain::{
    block::Block,
    transaction::Transaction,
    transparent,
    work::difficulty::ExpandedDifficulty,
    work::difficulty::{Work, U256},
};

pub mod setup;

/// Helper trait for constructing "valid" looking chains of blocks
pub trait FakeChainHelper {
    fn make_fake_child(&self) -> Arc<Block>;

    /// Clone this block with distinct nonces, sorted by descending raw hash.
    fn make_fake_siblings(&self, count: usize) -> Vec<Arc<Block>>;

    fn set_work(self, work: u128) -> Arc<Block>;

    fn set_block_commitment(self, commitment: [u8; 32]) -> Arc<Block>;
}

impl FakeChainHelper for Arc<Block> {
    fn make_fake_child(&self) -> Arc<Block> {
        let parent_hash = self.hash();
        let mut child = Block::clone(self);
        let mut transactions = mem::take(&mut child.transactions);
        let mut tx = transactions.remove(0);

        let input = match Arc::make_mut(&mut tx) {
            Transaction::V1 { inputs, .. } => &mut inputs[0],
            Transaction::V2 { inputs, .. } => &mut inputs[0],
            Transaction::V3 { inputs, .. } => &mut inputs[0],
            Transaction::V4 { inputs, .. } => &mut inputs[0],
            Transaction::V5 { inputs, .. } => &mut inputs[0],
            Transaction::V6 { inputs, .. } => &mut inputs[0],
        };

        match input {
            transparent::Input::Coinbase { height, .. } => height.0 += 1,
            _ => panic!("block must have a coinbase height to create a child"),
        }

        child.transactions.insert(0, tx);
        Arc::make_mut(&mut child.header).previous_block_hash = parent_hash;

        Arc::new(child)
    }

    fn make_fake_siblings(&self, count: usize) -> Vec<Arc<Block>> {
        let mut siblings: Vec<_> = (0..count)
            .map(|nonce| {
                let mut block = self.clone();
                Arc::make_mut(&mut Arc::make_mut(&mut block).header).nonce.0[..8]
                    .copy_from_slice(&u64::try_from(nonce).unwrap().to_le_bytes());
                block
            })
            .collect();
        siblings.sort_unstable_by_key(|block| std::cmp::Reverse(block.hash().0));
        siblings
    }

    fn set_work(mut self, work: u128) -> Arc<Block> {
        let work: U256 = work.into();
        let expanded = work_to_expanded(work);

        let block = Arc::make_mut(&mut self);
        Arc::make_mut(&mut block.header).difficulty_threshold = expanded.into();
        self
    }

    fn set_block_commitment(mut self, block_commitment: [u8; 32]) -> Arc<Block> {
        let block = Arc::make_mut(&mut self);
        Arc::make_mut(&mut block.header).commitment_bytes = block_commitment.into();
        self
    }
}

/// kogany: a configured Testnet with Zcash's testnet upgrade schedule (Heartwood at 903,800), for
/// the non-finalized vector tests built on `BLOCK_TESTNET_583999` and its fake children.
///
/// On a `ycash` build the default Testnet is Ycash's (Heartwood at 510,252), where that Zcash
/// block is past Heartwood, so its commitment is a chain history root and committing it needs
/// the parent's history tree, which an empty finalized state does not have. Each call returns a
/// new network instance, so YED test parameters can be registered on it.
pub(crate) fn testnet_with_zcash_heights() -> zakura_chain::parameters::Network {
    use zakura_chain::parameters::testnet::{ConfiguredActivationHeights, Parameters};

    Parameters::build()
        .with_activation_heights(ConfiguredActivationHeights {
            before_overwinter: Some(1),
            overwinter: Some(207_500),
            sapling: Some(280_000),
            blossom: Some(584_000),
            heartwood: Some(903_800),
            canopy: Some(1_028_500),
            ..Default::default()
        })
        .expect("Zcash's testnet heights are in order")
        .to_network()
        .expect("the configured testnet is valid")
}

/// Copies fixture data so a test can mutate it before submitting a new block.
pub fn copy_block_fixture(block: &zakura_chain::block::BlockRef) -> Arc<Block> {
    Arc::new(Block {
        header: Arc::new(*block.header()),
        transactions: block
            .transactions()
            .map(|tx| Arc::new(tx.clone()))
            .collect(),
        yugen_proofs: block.yugen_proofs().clone(),
    })
}

impl FakeChainHelper for BlockHandle {
    fn make_fake_child(&self) -> Arc<Block> {
        copy_block_fixture(self).make_fake_child()
    }

    fn make_fake_siblings(&self, count: usize) -> Vec<Arc<Block>> {
        copy_block_fixture(self).make_fake_siblings(count)
    }

    fn set_work(self, work: u128) -> Arc<Block> {
        copy_block_fixture(&self).set_work(work)
    }

    fn set_block_commitment(self, commitment: [u8; 32]) -> Arc<Block> {
        copy_block_fixture(&self).set_block_commitment(commitment)
    }
}

fn work_to_expanded(work: U256) -> ExpandedDifficulty {
    // Work is calculated from expanded difficulty with the equation `work = 2^256 / (expanded + 1)`
    // By balancing the equation we get `expanded = (2^256 / work) - 1`
    // `2^256` is too large to represent, so we instead use the following equivalent equations
    // `expanded = (2^256 / work) - (work / work)`
    // `expanded = (2^256 - work) / work`
    // `expanded = ((2^256 - 1) - work + 1) / work`
    // `(2^256 - 1 - work)` is equivalent to `!work` when work is a U256
    let expanded = (!work + 1) / work;
    ExpandedDifficulty::from(expanded)
}

#[test]
fn round_trip_work_expanded() {
    use proptest::prelude::*;

    let _init_guard = zakura_test::init();

    proptest!(|(work_before in any::<Work>())| {
        let work: U256 = work_before.as_u256();
        let expanded = work_to_expanded(work);
        let work_after = Work::try_from(expanded).unwrap();
        prop_assert_eq!(work_before, work_after);
    });
}

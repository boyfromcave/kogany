//! Guards of `qa/UPSTREAM_DECISIONS.md`: a finalized block's proof sidecar in raw reads and in
//! the read budget.
//!
//! Copyright (c) 2026 The Ycash developers. Distributed under the MIT software license.

use std::num::NonZeroU64;

use zakura_chain::block::Height;
use zakura_node_services::block_memory::{AdmissionFailure, ReadMemoryBudget, ReadMemoryExhausted};

use crate::{
    config::MAX_DECODED_BYTES_PER_WIRE_BYTE, service::finalized_state::FinalizedState, Config,
};

#[allow(dead_code)]
#[path = "../../../../../../../zakura-rpc/src/methods/tests/sync_guard/yugen_chain.rs"]
mod yugen_chain;

/// `1aab17764`, `4b890507f`: a raw read of a finalized block ends with its sidecar, a limit
/// applies to both together, and a read reserves the sidecar's bytes before it starts.
#[test]
fn sync_guard_yugen_the_memory_budgets_count_the_sidecar() {
    let _init_guard = zakura_test::init();
    let (blocks, expected) = yugen_chain::chain_with_a_sidecar_at_the_tip();
    let mut state = FinalizedState::new(&Config::ephemeral(), &yugen_chain::network())
        .expect("the state opens");
    for block in &blocks {
        state
            .commit_finalized_direct(block.clone().into(), None, None, "sync_guard")
            .expect("the block commits");
    }
    let tip = blocks.last().expect("a tip");
    let height = Height(u32::try_from(blocks.len() - 1).expect("a height")).into();
    let mut without = Vec::new();
    tip.zcash_serialize_without_sidecar(&mut without)
        .expect("writing to a vector never fails");
    let sidecar = &expected[without.len()..];
    assert!(!sidecar.is_empty());

    let mut db = state.db.clone();
    let raw = db.raw_block_bytes_within(height, expected.len());
    assert_eq!(raw.as_ref(), Some(&expected), "the limit fits both");
    assert_eq!(db.raw_block_bytes_within(height, expected.len() - 1), None);
    assert_eq!(db.raw_block_bytes_within(height, without.len()), None);

    let bytes = |len: usize| u64::try_from(len).expect("a length");
    let raw_bound = bytes(expected.len());
    let bound = bytes(without.len()) * MAX_DECODED_BYTES_PER_WIRE_BYTE + bytes(sidecar.len());
    let limit = 16 * bound;
    let budget = ReadMemoryBudget::new(NonZeroU64::new(limit).expect("not zero"));
    db.read_capacity.memory = budget.clone();
    // Another holder leaves exactly `room` bytes of the limit.
    let leave = |room: u64| {
        budget
            .try_reserve(limit - room)
            .expect("the budget is free")
    };

    let other = leave(raw_bound);
    let raw = db
        .raw_block_result(height)
        .expect("it fits")
        .expect("a tip");
    assert_eq!(raw.as_slice(), expected);
    assert!(
        budget.retained_bytes() >= limit,
        "the answer keeps its charge"
    );
    drop((raw, other));
    let other = leave(raw_bound - 1);
    assert_eq!(
        db.raw_block_result(height).unwrap_err(),
        ReadMemoryExhausted
    );
    drop(other);

    let other = leave(bound);
    let block = db.block(height).expect("it fits").expect("a tip");
    assert_eq!(*block.yugen_proofs(), tip.yugen_proofs);
    drop((block, other));
    let other = leave(bound - 1);
    assert_eq!(db.block(height).unwrap_err(), AdmissionFailure::Capacity);
    drop(other);
    assert_eq!(budget.retained_bytes(), 0);
}

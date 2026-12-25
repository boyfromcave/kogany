//! Guards of `qa/UPSTREAM_DECISIONS.md`: what the block limit and the measured size count.
//!
//! Copyright (c) 2026 The Ycash developers. Distributed under the MIT software license.

use std::sync::Arc;

use crate::{
    block::{Block, YugenProofEntry, YugenSidecar, MAX_BLOCK_BYTES},
    serialization::{ZcashDeserialize, ZcashSerialize},
    transaction::{self, LockTime, Transaction},
    transparent,
};

fn block() -> Block {
    Block::zcash_deserialize(&zakura_test::vectors::BLOCK_MAINNET_1_BYTES[..])
        .expect("the vector is a block")
}

fn sidecar(bytes: usize) -> YugenSidecar {
    YugenSidecar {
        entries: vec![YugenProofEntry {
            txid: transaction::Hash([7; 32]),
            proofs: vec![vec![1; bytes / 2], vec![2; bytes - bytes / 2]],
        }],
    }
}

/// A version 1 transaction of exactly `size` bytes.
fn transaction_of(size: usize) -> Transaction {
    let with_script = |len: usize| Transaction::V1 {
        inputs: vec![],
        outputs: vec![transparent::Output {
            value: 0.try_into().expect("zero is an amount"),
            lock_script: transparent::Script::new(&vec![0x51; len]),
        }],
        lock_time: LockTime::unlocked(),
    };
    // At these sizes the script's length prefix has 5 bytes.
    let overhead = with_script(70_000).zcash_serialized_size() - 70_000;
    let transaction = with_script(size - overhead);
    assert_eq!(transaction.zcash_serialized_size(), size);
    transaction
}

/// `94ba5c418`: the 2,000,000 bytes are for the block, or the transaction, alone; what follows it
/// comes on top.
#[test]
fn sync_guard_the_limit_covers_only_what_precedes_the_trailing_bytes() {
    let limit = usize::try_from(MAX_BLOCK_BYTES).expect("the limit fits");
    let mut base = block();
    let free = limit - base.serialized_size_without_sidecar();

    for (size, accepted) in [(free, true), (free + 1, false)] {
        base.transactions.truncate(1);
        base.transactions.push(Arc::new(transaction_of(size)));
        base.yugen_proofs = sidecar(2_000_000);
        let bytes = base.zcash_serialize_to_vec().expect("a vector never fails");
        let mut unread = &bytes[..];
        let read = Block::zcash_deserialize_with_sidecar(&mut unread);
        assert_eq!(read.is_ok(), accepted, "a block of {size} bytes more");
        if accepted {
            assert_eq!(read.expect("checked above"), base);
            assert!(unread.is_empty());
        }
    }

    for (size, accepted) in [(limit, true), (limit + 1, false)] {
        let transaction = transaction_of(size);
        let mut bytes = transaction
            .zcash_serialize_to_vec()
            .expect("a vector never fails");
        bytes.extend([9; 100]);
        let mut unread = &bytes[..];
        let read = Transaction::zcash_deserialize_with_trailing(&mut unread);
        assert_eq!(read.is_ok(), accepted, "a transaction of {size} bytes");
        if accepted {
            assert_eq!(read.expect("checked above"), transaction);
            assert_eq!(unread, [9; 100]);
        }
    }
}

/// `4b890507f`: every memory budget measures a block with this function.
#[test]
fn sync_guard_the_measured_size_counts_the_sidecar() {
    let mut block = block();
    let without = block.attributed_memory_size_bytes();
    block.yugen_proofs = sidecar(2_000_000);
    let with = block.attributed_memory_size_bytes();
    assert!(with - without >= 2_000_000, "{without} against {with}");
}

/// Upstream's test of the parallel hashes needs versions 5 and 6; this one runs on Ycash.
#[test]
fn the_parallel_transaction_hashes_are_the_sequential_ones() {
    let sapling = Block::zcash_deserialize(&zakura_test::vectors::BLOCK_MAINNET_419201_BYTES[..])
        .expect("the vector is a block");
    let mut block = block();
    let transactions = [&block.transactions[..], &sapling.transactions[..]].concat();
    for count in [1, 63, 64, 65, 129] {
        block.transactions = transactions.iter().cycle().take(count).cloned().collect();
        let hashes = block.transaction_hashes();
        let auth = block.auth_data_digests();
        let expected: Vec<_> = block.transactions().map(|tx| tx.hash()).collect();
        assert_eq!(hashes.as_ref(), expected, "{count} transactions");
        let expected: Vec<_> = block.transactions().map(|tx| tx.unmined_id()).collect();
        assert_eq!(auth.unmined_ids(&hashes).collect::<Vec<_>>(), expected);
        assert_eq!(auth.root, block.auth_data_root());
    }
}

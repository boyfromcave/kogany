// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! kogany (Yugen M5, package Y9): the mempool's Yugen conflicts and a bundle's supersede.
//!
//! Four-part check (AGENTS.md rule 4): ycashd keeps a pooled Yugen transaction's nullifiers and
//! a pooled bundle's deposit coins in maps (`mapYugenNullifiers`, `mapYugenDeposits`), refuses
//! a candidate that spends a coin a pooled bundle deposits or a nullifier a pooled transaction
//! spends (`bad-yugen-bundle-deposit-in-mempool`, `bad-yugen-nullifier-in-mempool`, no score),
//! except that a bundle carrying a pooled leaf's every transfer, field for field, supersedes
//! that leaf and its descendants (lead decision (a), `BundleCoversLeaf`, `removeConflicts`;
//! ycash6 `src/yugen/state.cpp:1350-1408`, `src/main.cpp:2358-2366` at `upgrade/yugen`
//! `2e17f797b`). Zakura's verified set knows the transparent outpoints and the Sapling and
//! Orchard nullifiers its transactions spend, not Yugen's. So the adaptation is these rules over
//! the stored Yugen transactions at insertion, which returns the leaves a bundle supersedes.
//! The pool is scanned rather than indexed: the facts stay in one place (the stored
//! transactions) and the pool's Yugen part is small. Rung: policy only.

use std::collections::HashSet;

use kogany_yugen::yugen_ref::transfer::Transfer;
use zakura_chain::{
    transaction::{self, Transaction},
    transparent,
};

/// A Yugen conflict with the mempool (ycashd's `REJECT_DUPLICATE` reasons).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(
    any(test, feature = "proptest-impl"),
    derive(proptest_derive::Arbitrary)
)]
pub enum YugenPoolConflict {
    /// `bad-yugen-nullifier-in-mempool`.
    NullifierInMempool,
    /// `bad-yugen-bundle-deposit-in-mempool`.
    DepositInMempool,
}

impl YugenPoolConflict {
    /// ycashd's reject reason.
    pub fn reason(self) -> &'static str {
        match self {
            YugenPoolConflict::NullifierInMempool => "bad-yugen-nullifier-in-mempool",
            YugenPoolConflict::DepositInMempool => "bad-yugen-bundle-deposit-in-mempool",
        }
    }
}

/// A transaction's Yugen parts: its transfers and, for a bundle, the coins its deposits spend.
struct Parts {
    bundle: bool,
    transfers: Vec<Transfer>,
    deposits: Vec<transparent::OutPoint>,
}

fn parts(tx: &Transaction) -> Option<Parts> {
    let field = tx.yugen()?;
    if field.is_bundle() {
        let bundle = kogany_yugen::bundle::decode(&field.transfer).ok()?;
        let deposits = bundle
            .records
            .iter()
            .flat_map(|r| r.vin.iter())
            .map(|input| transparent::OutPoint {
                hash: transaction::Hash(input.prevout.txid),
                index: input.prevout.index,
            })
            .collect();
        Some(Parts {
            bundle: true,
            transfers: bundle.records.into_iter().map(|r| r.transfer).collect(),
            deposits,
        })
    } else {
        Some(Parts {
            bundle: false,
            transfers: vec![kogany_yugen::leaf::decode_transfer(&field.transfer).ok()?],
            deposits: Vec::new(),
        })
    }
}

/// ycashd `SameTransfer`.
fn same_transfer(a: &Transfer, b: &Transfer) -> bool {
    a.fee_class == b.fee_class
        && a.anchor_slot == b.anchor_slot
        && a.flags() == b.flags()
        && a.nf == b.nf
        && a.cm == b.cm
        && a.value_balance == b.value_balance
}

/// ycashd `BundleCoversLeaf`: `leaf` is a leaf whose every transfer the bundle carries.
fn covers(bundle: &[Transfer], leaf: &Parts) -> bool {
    !leaf.bundle
        && !leaf.transfers.is_empty()
        && leaf
            .transfers
            .iter()
            .all(|t| bundle.iter().any(|b| same_transfer(t, b)))
}

/// The Yugen rules of a candidate `tx` against the `pooled` transactions: the ids of the leaves
/// a bundle supersedes (to be removed with their descendants before it is stored), or the
/// conflict that refuses it.
pub fn admit<'a>(
    tx: &Transaction,
    pooled: impl Iterator<Item = &'a Transaction>,
) -> Result<Vec<transaction::Hash>, YugenPoolConflict> {
    let pooled: Vec<(&Transaction, Parts)> = pooled
        .filter_map(|p| parts(p).map(|parts| (p, parts)))
        .collect();
    let candidate = parts(tx);
    if pooled.is_empty() {
        return Ok(Vec::new());
    }
    // §15.5: a coin a pooled bundle's deposit spends is not spent by another transaction.
    let inputs: HashSet<transparent::OutPoint> =
        tx.inputs().iter().filter_map(|i| i.outpoint()).collect();
    if pooled
        .iter()
        .any(|(_, p)| p.deposits.iter().any(|d| inputs.contains(d)))
    {
        return Err(YugenPoolConflict::DepositInMempool);
    }
    let Some(candidate) = candidate else {
        return Ok(Vec::new());
    };
    let mut superseded: Vec<transaction::Hash> = Vec::new();
    let mut supersede = |p: &Transaction| {
        let id = p.hash();
        if !superseded.contains(&id) {
            superseded.push(id);
        }
    };
    for nf in candidate.transfers.iter().flat_map(|t| t.nf.iter()) {
        for (p, parts) in &pooled {
            if !parts.transfers.iter().any(|t| t.nf.contains(nf)) {
                continue;
            }
            if candidate.bundle && covers(&candidate.transfers, parts) {
                supersede(p);
            } else {
                return Err(YugenPoolConflict::NullifierInMempool);
            }
        }
    }
    // A bundle's deposit coins: not spent in the pool, except by a leaf it supersedes.
    for deposit in &candidate.deposits {
        for (p, parts) in &pooled {
            if parts.deposits.contains(deposit) {
                return Err(YugenPoolConflict::DepositInMempool);
            }
            let spends = p.inputs().iter().any(|i| i.outpoint() == Some(*deposit));
            if spends {
                if covers(&candidate.transfers, parts) {
                    supersede(p);
                } else {
                    return Err(YugenPoolConflict::DepositInMempool);
                }
            }
        }
    }
    Ok(superseded)
}

#[cfg(test)]
mod tests {
    use zakura_chain::serialization::ZcashDeserializeInto;

    use super::*;

    fn vector(name: &str) -> Transaction {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/yugen/yv/transactions.json");
        let doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).expect("read")).expect("JSON");
        let v = doc["transactions"]
            .as_array()
            .expect("transactions")
            .iter()
            .find(|v| v["name"] == name)
            .expect("the vector exists")
            .clone();
        hex::decode(v["encoding"].as_str().expect("hex"))
            .expect("hex")
            .zcash_deserialize_into()
            .expect("the vector parses")
    }

    /// A leaf with the given transfer bytes (the leaf vector's other fields).
    fn leaf_with(transfer: Vec<u8>) -> Transaction {
        let mut tx = vector("leaf-plain");
        if let Transaction::V4 {
            yugen: Some(field), ..
        } = &mut tx
        {
            field.transfer = transfer;
        }
        tx
    }

    #[test]
    fn a_second_spend_of_a_pooled_nullifier_is_refused() {
        let leaf = vector("leaf-plain");
        assert_eq!(
            admit(&leaf, std::iter::once(&leaf)),
            Err(YugenPoolConflict::NullifierInMempool)
        );
        assert_eq!(admit(&leaf, std::iter::empty()), Ok(Vec::new()));
    }

    /// ycash6 `yugen_bundle_supersede.py`'s rule: a bundle carrying a pooled leaf's transfer
    /// supersedes it; a leaf carrying a pooled bundle's nullifier is refused.
    #[test]
    fn a_bundle_supersedes_the_leaves_it_carries() {
        let bundle = vector("bundle-plain");
        let field = bundle.yugen().expect("a bundle");
        let decoded = kogany_yugen::bundle::decode(&field.transfer).expect("decodes");
        let first = decoded.records[0].transfer.clone();
        let leaf = leaf_with(first.encode());
        assert_eq!(
            admit(&bundle, std::iter::once(&leaf)),
            Ok(vec![leaf.hash()])
        );
        assert_eq!(
            admit(&leaf, std::iter::once(&bundle)),
            Err(YugenPoolConflict::NullifierInMempool)
        );
        // A leaf sharing a nullifier but not the transfer is a conflict, not superseded.
        let mut other = first;
        other.value_balance = other.value_balance.wrapping_add(1);
        let other = leaf_with(other.encode());
        if parts(&other).is_some() {
            assert_eq!(
                admit(&bundle, std::iter::once(&other)),
                Err(YugenPoolConflict::NullifierInMempool)
            );
        }
    }
}

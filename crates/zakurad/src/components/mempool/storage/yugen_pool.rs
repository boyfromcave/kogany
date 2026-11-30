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
    // Every pooled transaction, Yugen or not: a bundle's deposit coin may be spent by a plain
    // pooled transaction (ycashd `pool.spenderOf`, which reads every pooled input).
    let pooled: Vec<(&Transaction, Option<Parts>)> = pooled.map(|p| (p, parts(p))).collect();
    let candidate = parts(tx);
    // §15.5: a coin a pooled bundle's deposit spends is not spent by another transaction.
    let inputs: HashSet<transparent::OutPoint> =
        tx.inputs().iter().filter_map(|i| i.outpoint()).collect();
    if pooled
        .iter()
        .filter_map(|(_, p)| p.as_ref())
        .any(|p| p.deposits.iter().any(|d| inputs.contains(d)))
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
            let Some(parts) = parts else { continue };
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
    // A bundle's deposit coins: not spent in the pool by any transaction, except by a leaf it
    // supersedes (ycashd `CheckMempoolTx`: `spenderOf(p)` not covered, or `yugenDepositTx(p)`).
    for deposit in &candidate.deposits {
        for (p, parts) in &pooled {
            if parts
                .as_ref()
                .is_some_and(|parts| parts.deposits.contains(deposit))
            {
                return Err(YugenPoolConflict::DepositInMempool);
            }
            let spends = p.inputs().iter().any(|i| i.outpoint() == Some(*deposit));
            if spends {
                match parts {
                    Some(parts) if covers(&candidate.transfers, parts) => supersede(p),
                    _ => return Err(YugenPoolConflict::DepositInMempool),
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

    /// Review M-1: a bundle's deposit coin and a pooled spend of it conflict in both directions,
    /// whether the spender is a Yugen transaction or a plain one (ycashd `spenderOf` reads the
    /// inputs of every pooled transaction).
    #[test]
    fn a_deposit_coin_spent_by_a_plain_pooled_transaction_is_a_conflict() {
        let bundle = vector("bundle-records");
        let deposits = parts(&bundle).expect("a bundle").deposits;
        assert!(!deposits.is_empty());
        // A plain transaction (the leaf vector without its Yugen field) spending that coin.
        let plain_spending = |outpoint: transparent::OutPoint| {
            let mut tx = vector("leaf-deposit");
            if let Transaction::V4 { inputs, yugen, .. } = &mut tx {
                *yugen = None;
                match inputs.first_mut() {
                    Some(transparent::Input::PrevOut { outpoint: o, .. }) => *o = outpoint,
                    _ => panic!("the vector has a transparent input"),
                }
            }
            assert!(tx.yugen().is_none());
            tx
        };
        let spender = plain_spending(deposits[0]);
        assert_eq!(
            admit(&bundle, std::iter::once(&spender)),
            Err(YugenPoolConflict::DepositInMempool)
        );
        assert_eq!(
            admit(&spender, std::iter::once(&bundle)),
            Err(YugenPoolConflict::DepositInMempool)
        );
        // A plain transaction spending another coin conflicts with nothing.
        let other = plain_spending(transparent::OutPoint {
            hash: transaction::Hash([0x77; 32]),
            index: 3,
        });
        assert_eq!(admit(&bundle, std::iter::once(&other)), Ok(Vec::new()));
        assert_eq!(admit(&other, std::iter::once(&bundle)), Ok(Vec::new()));
        // A Yugen leaf spending the coin that the bundle does not carry: a conflict too.
        let mut leaf = vector("leaf-deposit");
        if let Transaction::V4 { inputs, .. } = &mut leaf {
            if let Some(transparent::Input::PrevOut { outpoint, .. }) = inputs.first_mut() {
                *outpoint = deposits[0];
            }
        }
        assert_eq!(
            admit(&bundle, std::iter::once(&leaf)),
            Err(YugenPoolConflict::DepositInMempool)
        );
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

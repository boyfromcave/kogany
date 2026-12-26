// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE-MIT or https://www.opensource.org/licenses/mit-license.php .

//! beta7 IN-11: index rows and value pools for coins of the two new output forms made before
//! the update (Bonsai `20 <32> 53 c2`, Falcon multisig `20 <32> 52 c3`).
//!
//! 6.25.0-beta6, and a build that has not built a form, reads these scripts as ordinary ones: it
//! writes no address row for them and counts them as `transparent_ecc`. A build that has a form
//! makes this good once, when the state is opened, before a block is committed or an RPC is
//! answered ([`ZakuraDb::add_pre_update_form_rows`]):
//!
//! 1. **The pass** walks `utxo_by_out_loc` from the height after the marker and adds, for each
//!    output of a built form without a row, what the block writer would have added: the
//!    `utxo_loc_by_transparent_addr_loc` and `tx_loc_by_transparent_addr_loc` rows and the
//!    address's balance and received total, the lowest output location being the address
//!    location. The coin set is enough: no coin of these forms can have been spent where its
//!    form was not built, since no such build has the form's spend rule. Rows, balances and the
//!    marker go in one batch; a balance is written whole, so both balance write modes read it.
//! 2. **The pools** from the lowest height with an added output are deleted and filled again by
//!    the existing fill. On a pruned node, whose blocks are gone, the amounts move in the tip's
//!    row only, and that is logged.
//! 3. **The marker** ([`FormRowsMarker`]), a key in `pruning_metadata`: the finalized height up to
//!    which rows are complete and the forms they cover. The block writer moves it with each
//!    block; beta6 does not know it. A marker below the tip means another binary wrote there; one
//!    above the tip, or for other forms, is not trusted and the pass starts from the beginning.
//!
//! The state format stays 30.8.0: no column family is added. Where no form is built (this
//! release) nothing runs and nothing is written.

use std::collections::HashMap;

use zakura_chain::{
    block::Height,
    parameters::{Network, PqFeature},
    transparent::{self, pq_multisig::pq_forms_built},
};

use crate::{
    service::finalized_state::{
        disk_db::{DiskWriteBatch, ReadDisk, WriteDisk},
        disk_format::{
            transparent::{
                AddressBalanceLocation, AddressLocation, AddressTransaction, AddressUnspentOutput,
                OutputLocation,
            },
            upgrade::{add_transparent_pools::fill_transparent_pools, cancel_channel},
            TransactionLocation,
        },
        zakura_db::{transparent::UnindexedSpends, ZakuraDb},
        PRUNING_METADATA,
    },
    transparent_pools::compiled_seed,
    FromDisk, IntoDisk,
};

/// The bit of Bonsai in [`FormRowsMarker::forms`].
const FORM_BONSAI: u8 = 1;
/// The bit of Falcon multisig in [`FormRowsMarker::forms`].
const FORM_MULTISIG: u8 = 2;

/// The forms this build indexes, as marker bits; 0 where none is built.
pub(crate) fn built_forms() -> u8 {
    let built = pq_forms_built();
    (if built(PqFeature::Bonsai) {
        FORM_BONSAI
    } else {
        0
    }) | (if built(PqFeature::Multisig) {
        FORM_MULTISIG
    } else {
        0
    })
}

/// Is `address` one of the two new forms.
fn is_new_form(address: &transparent::Address) -> bool {
    matches!(
        address,
        transparent::Address::PayToPqKeyHash {
            scheme: transparent::pq_multisig::SCHEME_BONSAI,
            ..
        } | transparent::Address::PayToPqMultisig { .. }
    )
}

/// The key of the marker in `pruning_metadata`, distinct from the other keys there.
#[derive(Debug)]
struct FormRowsKey;

impl IntoDisk for FormRowsKey {
    type Bytes = &'static [u8];

    fn as_bytes(&self) -> Self::Bytes {
        b"ycash_pq_form_rows_complete_to"
    }
}

/// The finalized height up to which the rows of the new forms are complete, and the forms.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) struct FormRowsMarker {
    /// The height.
    pub height: Height,
    /// The forms ([`built_forms`]) the rows cover.
    pub forms: u8,
}

impl IntoDisk for FormRowsMarker {
    type Bytes = [u8; 5];

    fn as_bytes(&self) -> Self::Bytes {
        let h = self.height.0.to_be_bytes();
        [h[0], h[1], h[2], h[3], self.forms]
    }
}

impl FromDisk for FormRowsMarker {
    fn from_bytes(bytes: impl AsRef<[u8]>) -> Self {
        let b = bytes.as_ref();
        // An unreadable marker reads as "nothing complete": the pass starts from the beginning.
        match <[u8; 5]>::try_from(b) {
            Ok([a, b, c, d, forms]) => Self {
                height: Height(u32::from_be_bytes([a, b, c, d])),
                forms,
            },
            Err(_) => Self {
                height: Height(0),
                forms: 0,
            },
        }
    }
}

/// What a pass did.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct FormRowsPass {
    /// The outputs given rows.
    pub outputs: usize,
    /// The lowest height of such an output.
    pub lowest: Option<Height>,
    /// The pools were moved in the tip's row only (a pruned node).
    pub pools_at_tip_only: bool,
}

impl DiskWriteBatch {
    /// Moves the marker to `height` for the forms this build has, with a block written there
    /// (the block writer). Nothing where no form is built.
    pub(crate) fn prepare_form_rows_marker_batch(&mut self, zakura_db: &ZakuraDb, height: Height) {
        let forms = built_forms();
        if forms == 0 {
            return;
        }
        let pruning_metadata = zakura_db.db.cf_handle(PRUNING_METADATA).unwrap();
        self.zs_insert(
            &pruning_metadata,
            FormRowsKey,
            FormRowsMarker { height, forms },
        );
    }
}

impl ZakuraDb {
    /// The marker, if any.
    pub(crate) fn form_rows_marker(&self) -> Option<FormRowsMarker> {
        let pruning_metadata = self.db.cf_handle(PRUNING_METADATA)?;
        self.db.zs_get(&pruning_metadata, &FormRowsKey)
    }

    /// The pass at open (module docs). A no-op where no form is built, on an empty state, and
    /// where the marker is at the tip for the same forms.
    pub(crate) fn add_pre_update_form_rows(&self) -> Result<FormRowsPass, String> {
        let forms = built_forms();
        let Some(tip) = self.finalized_tip_height() else {
            return Ok(FormRowsPass::default());
        };
        if forms == 0 {
            return Ok(FormRowsPass::default());
        }
        let start = match self.form_rows_marker() {
            Some(marker) if marker.forms == forms && marker.height <= tip => {
                match marker.height.next() {
                    Ok(next) => next,
                    Err(_) => return Ok(FormRowsPass::default()),
                }
            }
            _ => Height(0),
        };
        if start > tip {
            // A refill that an earlier start did not finish goes on from its last row.
            if self
                .last_transparent_pools_row()
                .is_some_and(|(last, _)| last < tip)
            {
                let (_keep_open, never_cancel) = cancel_channel();
                fill_transparent_pools(self, tip, compiled_seed(), &never_cancel)
                    .map_err(|error| format!("refilling the value pools failed: {error:?}"))?;
            }
            return Ok(FormRowsPass::default());
        }

        let network = self.network();
        let with_rows = !self.skips_transparent_indexes();
        let utxo_by_out_loc = self.db.cf_handle("utxo_by_out_loc").unwrap();
        let utxo_loc_by_addr = self
            .db
            .cf_handle("utxo_loc_by_transparent_addr_loc")
            .unwrap();
        let tx_loc_by_addr = self.db.cf_handle("tx_loc_by_transparent_addr_loc").unwrap();
        let from = OutputLocation::from_output_index(TransactionLocation::from_usize(start, 0), 0);

        let mut batch = DiskWriteBatch::new();
        let mut balances: HashMap<transparent::Address, AddressBalanceLocation> = HashMap::new();
        let mut pass = FormRowsPass::default();
        let (mut pq3, mut multisig) = (0i64, 0i64);
        for (location, output) in self
            .db
            .zs_forward_range_iter::<_, OutputLocation, transparent::Output, _>(
                &utxo_by_out_loc,
                from..,
            )
        {
            let Some(address) = output.address(&network) else {
                continue;
            };
            if !is_new_form(&address) {
                continue;
            }
            if with_rows {
                let balance = match balances.get_mut(&address) {
                    Some(balance) => balance,
                    None => {
                        let balance = self
                            .address_balance_location(&address)
                            .unwrap_or_else(|| AddressBalanceLocation::new(location));
                        balances.entry(address).or_insert(balance)
                    }
                };
                let row = AddressUnspentOutput::new(balance.address_location(), location);
                if self.db.zs_contains(&utxo_loc_by_addr, &row) {
                    continue;
                }
                balance
                    .receive_output(&output)
                    .map_err(|error| format!("a balance leaves its range: {error}"))?;
                let tx_row = AddressTransaction::new(
                    balance.address_location(),
                    location.transaction_location(),
                );
                batch.zs_insert(&utxo_loc_by_addr, row, ());
                batch.zs_insert(&tx_loc_by_addr, tx_row, ());
            }
            pass.outputs += 1;
            pass.lowest = Some(
                pass.lowest
                    .map_or(location.height(), |h| h.min(location.height())),
            );
            let value = i64::from(output.value());
            match address {
                transparent::Address::PayToPqMultisig { .. } => multisig += value,
                _ => pq3 += value,
            }
        }
        let balance_cf = self.address_balance_cf();
        for (address, balance) in balances {
            batch.zs_insert(&balance_cf, address, balance);
        }

        let pruned_at = |height: Height| {
            self.lowest_retained_height()
                .is_some_and(|low| low > height)
        };
        let refill_from = pass.lowest.filter(|lowest| !pruned_at(*lowest));
        if let Some(lowest) = pass.lowest {
            if let Some(from) = refill_from {
                batch.delete_transparent_pools_from(self, from);
            } else if let Some(mut record) = self.transparent_pools_at(tip) {
                record.pq3 = record.pq3.saturating_add(pq3);
                record.multisig = record.multisig.saturating_add(multisig);
                batch.insert_transparent_pools(self, tip, &record);
                pass.pools_at_tip_only = true;
                warn!(
                    ?lowest,
                    ?tip,
                    "post-quantum outputs made before the update are counted in the value pools \
                     of the tip only: their blocks are pruned"
                );
            }
        }
        let pruning_metadata = self.db.cf_handle(PRUNING_METADATA).unwrap();
        batch.zs_insert(
            &pruning_metadata,
            FormRowsKey,
            FormRowsMarker { height: tip, forms },
        );
        self.write_batch(batch)
            .map_err(|error| format!("writing the rows failed: {error}"))?;

        if refill_from.is_some() {
            let (_keep_open, never_cancel) = cancel_channel();
            fill_transparent_pools(self, tip, compiled_seed(), &never_cancel)
                .map_err(|error| format!("refilling the value pools failed: {error:?}"))?;
        }
        if pass.outputs > 0 {
            info!(
                outputs = pass.outputs,
                lowest = ?pass.lowest,
                ?tip,
                "added the index rows of post-quantum outputs made before the update"
            );
        }
        Ok(pass)
    }
}

/// Step 4, the safety net: the coins of the new forms that `height`'s block spends and that have
/// no row in `utxo_loc_by_transparent_addr_loc` (nor are the block's own new outputs). The block
/// writer neither debits them, nor deletes a row, nor writes a spend entry for them; each is
/// logged once.
pub(crate) fn unindexed_form_spends<'a>(
    db: &ZakuraDb,
    network: &Network,
    height: Height,
    spent: impl IntoIterator<Item = (&'a transparent::OutPoint, &'a transparent::Output)>,
    address_location: impl Fn(&transparent::Address) -> Option<AddressLocation>,
) -> UnindexedSpends {
    let mut unindexed = UnindexedSpends::default();
    let utxo_loc_by_addr = db.db.cf_handle("utxo_loc_by_transparent_addr_loc").unwrap();
    for (outpoint, output) in spent {
        let Some(address) = output.address(network).filter(is_new_form) else {
            continue;
        };
        // A coin whose transaction is not yet in the database is one of this block's outputs.
        let Some(location) = db
            .output_location(outpoint)
            .filter(|location| location.height() != height)
        else {
            continue;
        };
        let has_row = address_location(&address).is_some_and(|address_location| {
            db.db.zs_contains(
                &utxo_loc_by_addr,
                &AddressUnspentOutput::new(address_location, location),
            )
        });
        if !has_row {
            warn!(
                ?outpoint,
                ?height,
                "a spent post-quantum coin has no index row: its address is not debited"
            );
            unindexed.outpoints.insert(*outpoint);
            unindexed.locations.insert(location);
        }
    }
    unindexed
}

/// The key of a step-4 spend in `pruning_metadata`: the location of a coin spent without a row.
#[derive(Debug)]
struct UnindexedSpendKey(OutputLocation);

impl IntoDisk for UnindexedSpendKey {
    type Bytes = Vec<u8>;

    fn as_bytes(&self) -> Self::Bytes {
        let mut key = b"ycash_pq_unindexed_spend".to_vec();
        key.extend_from_slice(self.0.as_bytes().as_ref());
        key
    }
}

impl DiskWriteBatch {
    /// Records each step-4 spend, so an offline rollback knows exactly which spends it must not
    /// undo (a spending transaction may also pay the same address).
    pub(crate) fn prepare_unindexed_spend_markers(
        &mut self,
        zakura_db: &ZakuraDb,
        unindexed: &UnindexedSpends,
    ) {
        let pruning_metadata = zakura_db.db.cf_handle(PRUNING_METADATA).unwrap();
        for location in &unindexed.locations {
            self.zs_insert(&pruning_metadata, UnindexedSpendKey(*location), ());
        }
    }
}

/// Step 4 for an offline rollback: the forward write left out the spend of the coin at
/// `location` (its key is present), so nothing is undone; the key is deleted with the rollback.
pub(crate) fn rollback_spend_unindexed(
    db: &ZakuraDb,
    batch: &mut DiskWriteBatch,
    location: OutputLocation,
) -> bool {
    let pruning_metadata = db.db.cf_handle(PRUNING_METADATA).unwrap();
    let key = UnindexedSpendKey(location);
    if !db.db.zs_contains(&pruning_metadata, &key) {
        return false;
    }
    batch.zs_delete(&pruning_metadata, key);
    warn!(
        ?location,
        "a rolled-back spend of a post-quantum coin had no index row: nothing to restore"
    );
    true
}

/// Step 4 for a balance read: the value of the finalized coins of the new forms among
/// `addresses` that `chain` spends at or above `from` and that have no row. The chain index
/// debits them; the finalized balance never counted them, and the block writer will not debit
/// them, so the read adds them back.
pub(crate) fn unindexed_chain_spends_value(
    db: &ZakuraDb,
    chain: &crate::service::non_finalized_state::Chain,
    addresses: &std::collections::HashSet<transparent::Address>,
    from: Height,
) -> i64 {
    let Some(tip) = db.finalized_tip_height() else {
        return 0;
    };
    let utxo_loc_by_addr = db.db.cf_handle("utxo_loc_by_transparent_addr_loc").unwrap();
    let mut value = 0i64;
    for address in addresses.iter().filter(|address| is_new_form(address)) {
        let address_location = db
            .address_balance_location(address)
            .map(|balance| balance.address_location());
        for location in chain.partial_spent_locations(address, from) {
            if location.height() > tip {
                continue;
            }
            let has_row = address_location.is_some_and(|address_location| {
                db.db.zs_contains(
                    &utxo_loc_by_addr,
                    &AddressUnspentOutput::new(address_location, location),
                )
            });
            if !has_row {
                if let Some(utxo) = db.utxo_by_location(location) {
                    value += i64::from(utxo.utxo.output.value());
                }
            }
        }
    }
    value
}

#[cfg(test)]
mod tests;

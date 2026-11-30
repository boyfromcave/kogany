//! Add the Yugen upgrade's pool state column families (kogany Yugen M5, package Y6).
//!
//! The six Yugen column families are created empty when an older database is opened. That is
//! the right state for every block below the network's Yugen activation height, which is every
//! block an older database can hold on a network where the upgrade is not yet scheduled.
//!
//! A database whose finalized tip is already at or above the activation height was written by
//! code that did not compute the pool transition. ycash6 replays its `state.dat` from blocks;
//! Zakura has no finalized undo and this code no replay, so the migration refuses such a
//! database and asks for a resync (K-14), as the Vault upgrade's does.

use semver::Version;
use std::sync::mpsc::TryRecvError;
use zakura_chain::block::Height;

use crate::service::finalized_state::ZakuraDb;

use super::{CancelFormatChange, CancelReceiver, DiskFormatUpgrade, FormatChangeError};

/// Implements [`DiskFormatUpgrade`] for adding the Yugen column families.
pub struct Upgrade;

impl DiskFormatUpgrade for Upgrade {
    fn version(&self) -> Version {
        Version::new(30, 4, 0)
    }

    fn description(&self) -> &'static str {
        "add the Yugen upgrade's pool state column families"
    }

    fn run(
        &self,
        initial_finalized_tip_height: Option<Height>,
        db: &ZakuraDb,
        cancel_receiver: &CancelReceiver,
    ) -> Result<(), FormatChangeError> {
        check_cancelled(cancel_receiver)?;
        match missing_yugen_epoch(initial_finalized_tip_height, db) {
            Some(message) => Err(FormatChangeError::ResyncRequired(message)),
            None => Ok(()),
        }
    }

    fn validate(
        &self,
        db: &ZakuraDb,
        cancel_receiver: &CancelReceiver,
    ) -> Result<Result<(), String>, FormatChangeError> {
        check_cancelled(cancel_receiver)?;
        let below_activation = match (
            db.finalized_tip_height(),
            db.network().yugen_activation_height(),
        ) {
            (None, _) | (_, None) => true,
            (Some(tip), Some(activation)) => tip < activation,
        };
        if below_activation && db.has_yugen_state() {
            return Ok(Err(
                "Yugen state is stored but the finalized tip is below the Yugen activation height"
                    .to_string(),
            ));
        }
        if !below_activation && db.yugen_tip().is_none() {
            return Ok(Err(
                "the finalized tip is at or above the Yugen activation height but no pool state \
                 is stored"
                    .to_string(),
            ));
        }
        Ok(Ok(()))
    }
}

/// `Some(reason)` when the database holds Yugen-epoch blocks without their pool state.
fn missing_yugen_epoch(tip: Option<Height>, db: &ZakuraDb) -> Option<String> {
    let tip = tip?;
    let activation = db.network().yugen_activation_height()?;
    (tip >= activation && !db.has_yugen_state()).then(|| {
        format!(
            "the finalized tip {tip:?} is at or above the Yugen activation height {activation:?}, \
             but the database has no Yugen pool state"
        )
    })
}

fn check_cancelled(cancel_receiver: &CancelReceiver) -> Result<(), CancelFormatChange> {
    match cancel_receiver.try_recv() {
        Err(TryRecvError::Empty) => Ok(()),
        _ => Err(CancelFormatChange),
    }
}

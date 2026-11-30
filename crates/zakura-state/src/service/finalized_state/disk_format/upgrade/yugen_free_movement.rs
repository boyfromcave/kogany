//! The Yugen rules after the free-movement ruling (kogany Yugen, beta5; ycash6
//! `b5/free-movement`, state file version 7, where any other version is refused or replayed).
//!
//! No column family and no field is added: the pool state is the 30.4.0 layout (`B`, the tree
//! frontier, the per-block records, the nullifiers). What changed is the rule set that wrote it:
//! the pool cap is the network's schedule where it was the ratchet, so a bundled deposit the
//! earlier rules skipped (S3) may be one these rules apply; no withdrawal is refused above `K`;
//! a bundle is mined at most once. A pool state written under the earlier rules has the same
//! layout and may hold other decisions, and kogany's finalized pool state has no undo to
//! replay from (M5-D5). A database written by a record build (`kc/yg-yk*`, formats 30.5.0 to
//! 30.7.0: output locks, the withdrawal queue, the fee outflow) also holds tags and column
//! families this build does not read. So a database that already holds Yugen pool state is
//! refused with a resync; one without (Yugen not yet active on its chain) is taken as is.
//!
//! Only local and devnet databases hold Yugen state: no public network has a Yugen height.

use semver::Version;
use std::sync::mpsc::TryRecvError;
use zakura_chain::block::Height;

use crate::service::finalized_state::ZakuraDb;

use super::{CancelFormatChange, CancelReceiver, DiskFormatUpgrade, FormatChangeError};

/// Implements [`DiskFormatUpgrade`] for the free-movement rule set.
pub struct Upgrade;

impl DiskFormatUpgrade for Upgrade {
    fn version(&self) -> Version {
        Version::new(30, 8, 0)
    }

    fn description(&self) -> &'static str {
        "the Yugen rules after the free-movement ruling (the pool cap schedule, no K)"
    }

    fn run(
        &self,
        _initial_finalized_tip_height: Option<Height>,
        db: &ZakuraDb,
        cancel_receiver: &CancelReceiver,
    ) -> Result<(), FormatChangeError> {
        check_cancelled(cancel_receiver)?;
        match db.yugen_tip() {
            Some(tip) => Err(FormatChangeError::ResyncRequired(format!(
                "the database holds Yugen pool state up to height {} written under other Yugen \
                 rules (before the free-movement rules of beta5: the pool cap schedule, no \
                 withdrawal maximum); delete the state and resync",
                tip.height
            ))),
            None => Ok(()),
        }
    }

    fn validate(
        &self,
        _db: &ZakuraDb,
        cancel_receiver: &CancelReceiver,
    ) -> Result<Result<(), String>, FormatChangeError> {
        check_cancelled(cancel_receiver)?;
        Ok(Ok(()))
    }
}

fn check_cancelled(cancel_receiver: &CancelReceiver) -> Result<(), CancelFormatChange> {
    match cancel_receiver.try_recv() {
        Err(TryRecvError::Empty) => Ok(()),
        _ => Err(CancelFormatChange),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::Config,
        constants::{state_database_format_version_in_code, STATE_DATABASE_KIND},
        service::finalized_state::STATE_COLUMN_FAMILIES_IN_CODE,
    };
    use zakura_chain::parameters::{
        testnet::{ConfiguredActivationHeights, RegtestParameters},
        Network,
    };

    /// The 30.8.0 upgrade accepts a database without Yugen pool state and refuses (resync) one
    /// that already holds a Yugen tip.
    #[test]
    fn the_upgrade_refuses_a_database_with_a_yugen_tip() {
        let _init_guard = zakura_test::init();
        let network = Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
            vault: Some(16),
            yugen: Some(32),
            overwinter: Some(1),
            sapling: Some(1),
            blossom: Some(1),
            heartwood: Some(1),
            canopy: Some(1),
            ..Default::default()
        }));
        let dir = tempfile::TempDir::new().unwrap();
        let db = ZakuraDb::new(
            &Config {
                cache_dir: dir.path().to_path_buf(),
                ephemeral: false,
                ..Config::default()
            },
            STATE_DATABASE_KIND,
            &state_database_format_version_in_code(),
            &network,
            true,
            STATE_COLUMN_FAMILIES_IN_CODE
                .iter()
                .map(ToString::to_string),
            false,
        )
        .expect("opens");
        let (_cancel, receiver) = super::super::cancel_channel();
        assert!(Upgrade.run(None, &db, &receiver).is_ok());

        let tip = kogany_yugen::state::PoolTip {
            height: 40,
            hash: [1; 32],
            frontier: Default::default(),
            balance: 0,
        };
        let mut batch = crate::DiskWriteBatch::new();
        batch.put_yugen_tip_for_tests(&db, &tip);
        db.write_batch(batch).expect("writes");
        assert!(matches!(
            Upgrade.run(None, &db, &receiver),
            Err(FormatChangeError::ResyncRequired(_))
        ));
    }
}

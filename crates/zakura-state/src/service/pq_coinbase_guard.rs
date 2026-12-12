// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! kogany: the changed-heights guard of the PQ coinbase rule (Ycash build only; ycashd
//! `ReadPQCoinbaseHeights` / `WritePQCoinbaseHeights`, `ycash6 src/init.cpp`, doc/pqready.md
//! "Changed heights"). Not a consensus rule.
//!
//! The rule's two heights are not network upgrades: they have no branch ID and no epoch, so
//! nothing in the state notices when a node is restarted with other heights. Blocks it already
//! holds were checked under the old ones and are not examined again. So the state database
//! keeps the heights its chain was validated under, in a file beside it ([`FILE_NAME`]), as it
//! keeps its format version and a refused reorganisation. At start-up, where a height differs
//! and the node holds a block at or above the smaller of the old and the new height, that block
//! was checked under another rule: the node refuses to start and says how to rebuild
//! ([`StateInitError::PqCoinbaseHeightsChanged`]). Otherwise the new heights are recorded.
//!
//! A database with no record is a chain validated with neither height (every database made
//! before the rule existed, and every network that sets none).

use std::{fs, io, path::Path};

use zakura_chain::{block::Height, parameters::Network};

use crate::{service::non_finalized_state::reorg_guard::write_durably, StateInitError};

/// The file, in the state database's directory, that records the two step heights the chain
/// was validated under.
pub(crate) const FILE_NAME: &str = "ycash-pq-coinbase-heights";

/// A step height as the record and the refusal spell it: the number, or `none`.
fn name(height: Option<Height>) -> String {
    height.map_or_else(|| "none".to_string(), |height| height.0.to_string())
}

/// The record's text: `<step 1> <step 2>`, each a height or `none`.
fn format(heights: (Option<Height>, Option<Height>)) -> String {
    format!("{} {}\n", name(heights.0), name(heights.1))
}

/// Reads a record back; `None` for text that is not one.
fn parse(text: &str) -> Option<(Option<Height>, Option<Height>)> {
    let height = |field: &str| match field {
        "none" => Some(None),
        number => number.parse().ok().map(|height| Some(Height(height))),
    };
    let mut fields = text.split_whitespace();
    let heights = (height(fields.next()?)?, height(fields.next()?)?);
    fields.next().is_none().then_some(heights)
}

/// ycashd's `changedBelowTip`: did a height change, with a block of the node at or above the
/// smaller of the old and the new one? The genesis block is under neither step.
fn changed_below(was: Option<Height>, now: Option<Height>, highest: u32) -> bool {
    if was == now {
        return false;
    }
    let low = match (was, now) {
        (Some(was), Some(now)) => was.0.min(now.0),
        (Some(height), None) | (None, Some(height)) => height.0,
        (None, None) => return false,
    };
    highest >= low.max(1)
}

/// Compares the step heights of `network` with the ones recorded beside the state database at
/// `db_path`, whose highest block (the tip, or a restored non-finalized block beside it) is at
/// `highest`; `None` for a database with no block.
///
/// Returns the refusal where a changed height is at or below that block. Otherwise records the
/// network's heights, if they differ from the record, and returns `Ok`.
pub(crate) fn check_and_record(
    db_path: &Path,
    network: &Network,
    highest: Option<Height>,
) -> Result<(), StateInitError> {
    let path = db_path.join(FILE_NAME);
    let now = (
        network.pq_coinbase_step1_height(),
        network.pq_coinbase_step2_height(),
    );
    let was = match fs::read_to_string(&path) {
        Ok(text) => parse(&text).ok_or_else(|| StateInitError::PqCoinbaseHeightsRecord {
            path: path.clone(),
            source: format!("not a record of two heights: {text:?}").into(),
        })?,
        // No record: a chain validated with neither height.
        Err(error) if error.kind() == io::ErrorKind::NotFound => (None, None),
        Err(error) => {
            return Err(StateInitError::PqCoinbaseHeightsRecord {
                path,
                source: error.into(),
            })
        }
    };
    if was == now {
        return Ok(());
    }

    let highest = highest.map_or(0, |height| height.0);
    if changed_below(was.0, now.0, highest) || changed_below(was.1, now.1, highest) {
        return Err(StateInitError::PqCoinbaseHeightsChanged {
            step1: name(now.0),
            step1_was: name(was.0),
            step2: name(now.1),
            step2_was: name(was.1),
            height: highest,
            path: db_path.to_path_buf(),
        });
    }

    // A database that is not on disk yet has no directory and no chain: nothing to record.
    if !db_path.is_dir() {
        return Ok(());
    }
    write_durably(&path, format(now).as_bytes()).map_err(|error| {
        StateInitError::PqCoinbaseHeightsRecord {
            path,
            source: error.into(),
        }
    })
}

#[cfg(test)]
mod tests {
    use zakura_chain::parameters::testnet::{ConfiguredActivationHeights, RegtestParameters};

    use super::*;

    /// Regtest with PQREADY at 8 and the given step heights (an unset step 1 is PQREADY's).
    fn network(step1: Option<u32>, step2: Option<u32>) -> Network {
        Network::new_regtest(RegtestParameters {
            activation_heights: ConfiguredActivationHeights {
                overwinter: Some(1),
                sapling: Some(1),
                ycash: Some(1),
                blossom: Some(1),
                heartwood: Some(1),
                canopy: Some(1),
                pqready: Some(8),
                pq_coinbase_step1: step1,
                pq_coinbase_step2: step2,
                ..Default::default()
            },
            ..Default::default()
        })
    }

    fn check(dir: &Path, network: &Network, highest: Option<u32>) -> Result<(), String> {
        check_and_record(dir, network, highest.map(Height)).map_err(|error| error.to_string())
    }

    fn record(dir: &Path) -> Option<String> {
        fs::read_to_string(dir.join(FILE_NAME)).ok()
    }

    #[test]
    fn the_record_round_trips() {
        for heights in [
            (None, None),
            (Some(Height(8)), None),
            (Some(Height(20)), Some(Height(40))),
        ] {
            assert_eq!(parse(&format(heights)), Some(heights));
        }
        for text in ["", "8", "8 x", "8 40 2", "-1 none"] {
            assert_eq!(parse(text), None, "{text:?}");
        }
    }

    /// The first start records the heights; a restart with the same heights passes at any
    /// height; a restart with other heights passes while every block is below the smaller of
    /// the old and the new height, and is refused, with ycashd's first sentence, from there.
    #[test]
    fn changed_heights_are_refused_at_or_below_the_highest_block() {
        let dir = tempfile::tempdir().expect("a directory");
        let dir = dir.path();

        // No record and a network with no heights: nothing differs, nothing is written.
        let unset = Network::new_regtest(Default::default());
        assert_eq!(check(dir, &unset, Some(500)), Ok(()));
        assert_eq!(record(dir), None);

        // No record is a chain validated with neither height: heights that first appear at or
        // below the highest block are refused, above it they are recorded.
        let stepped = network(Some(20), Some(40));
        let refusal = |step1: &str, was1: &str, step2: &str, was2: &str, height: u32| {
            Err(format!(
                "The heights of the post-quantum coinbase rule have changed (step 1: {step1}, \
                 was {was1}; step 2: {step2}, was {was2}) and this node's chain (height \
                 {height}) has blocks validated under the old ones. You need to rebuild the \
                 state database: stop the node, delete the state cache directory {dir:?} and \
                 sync again"
            ))
        };
        assert_eq!(
            check(dir, &stepped, Some(20)),
            refusal("20", "none", "40", "none", 20)
        );
        assert_eq!(record(dir), None, "a refusal records nothing");
        assert_eq!(check(dir, &stepped, Some(19)), Ok(()));
        assert_eq!(record(dir).as_deref(), Some("20 40\n"));

        // The same heights: any height.
        for highest in [None, Some(0), Some(19), Some(40), Some(9_000)] {
            assert_eq!(check(dir, &stepped, highest), Ok(()));
        }

        // Step 2 moved from 40 to 60: fine below 40, refused from 40.
        let later = network(Some(20), Some(60));
        assert_eq!(
            check(dir, &later, Some(40)),
            refusal("20", "20", "60", "40", 40)
        );
        assert_eq!(record(dir).as_deref(), Some("20 40\n"));
        // Step 2 moved down to 30: the smaller height counts.
        assert_eq!(
            check(dir, &network(Some(20), Some(30)), Some(30)),
            refusal("20", "20", "30", "40", 30)
        );
        // Step 2 removed: refused from the old height.
        assert_eq!(
            check(dir, &network(Some(20), None), Some(41)),
            refusal("20", "20", "none", "40", 41)
        );
        // Step 1 moved while step 2 stays.
        assert_eq!(
            check(dir, &network(Some(10), Some(40)), Some(10)),
            refusal("10", "20", "40", "40", 10)
        );
        assert_eq!(check(dir, &later, Some(39)), Ok(()));
        assert_eq!(record(dir).as_deref(), Some("20 60\n"));

        // An empty database (and one that holds the genesis block only) takes any heights.
        for highest in [None, Some(0)] {
            assert_eq!(check(dir, &network(Some(8), Some(9)), highest), Ok(()));
            assert_eq!(check(dir, &later, highest), Ok(()));
        }

        // A record that cannot be read back stops the node.
        fs::write(dir.join(FILE_NAME), "garbage").expect("writes");
        assert!(check(dir, &later, Some(1))
            .expect_err("refused")
            .starts_with("cannot read or write the post-quantum coinbase heights record"));
    }
}

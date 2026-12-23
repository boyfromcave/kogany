// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! kogany: the changed-heights guard of the PQ coinbase rule (Ycash build only; ycashd
//! `ReadPQCoinbaseHeights` / `WritePQCoinbaseHeights`, `ycash6 src/init.cpp`, doc/pqready.md
//! "Changed heights"). Not a consensus rule.
//!
//! The rule's two heights, and the Falcon height its scheme test reads from step 1, are not
//! network upgrades: they have no branch ID and no epoch, so nothing in the state notices when a
//! node is restarted with other heights. Blocks it already holds were checked under the old ones
//! and are not examined again. So the state database keeps the heights its chain was validated
//! under, in a file in its directory ([`FILE_NAME`]), as it keeps its format version and a
//! refused reorganisation. At start-up, where a height differs and the node holds a block at or
//! above the smaller of the old and the new height (for the Falcon height: and at or above a
//! step 1 height, below which the scheme is not asked), that block was checked under another
//! rule: the node refuses to start and says how to rebuild
//! ([`StateInitError::PqCoinbaseHeightsChanged`]). Otherwise the new heights are recorded.
//!
//! The record is a file and not a database entry because the state's format rules make any new
//! column family or key a format version change, and this guard is not worth one. A copy of the
//! state that leaves the file out (the snapshot bundles copy the whole directory, so theirs keep
//! it, but a bundle made before the guard has none) is a database with blocks and no record. That
//! is read as follows:
//!
//! - no step height is set at or below the node's highest block: nothing the rule decides is in
//!   the chain, so the current heights are recorded and the node starts. Every database made
//!   before the guard, on every network that sets no step height, starts this way;
//! - otherwise the node cannot tell which heights its chain was validated under and refuses to
//!   start, naming the record to write if the copy is known to come from a node with the same
//!   heights, or the cache to delete ([`StateInitError::PqCoinbaseHeightsRecordMissing`]).
//!
//! The record is written whenever it is missing or differs, so after a node's first start with
//! this guard a missing record means a copy that lost it.
//!
//! The Sapling no-deposit height (PQREADY plan PQ-D8; ycashd `ReadSaplingNoDepositHeight` /
//! `WriteSaplingNoDepositHeight`, doc/yugen-node.md "Sapling no-deposit") is guarded the
//! same way, as the record's fourth field, after the coinbase heights (ycashd's order): where it
//! differs from the recorded one and the node holds a block at or above the smaller of the two,
//! the node refuses to start ([`StateInitError::SaplingNoDepositHeightChanged`]). A record
//! without the field (written by a release without the rule), or no record, is no record of it:
//! the node refuses to start where its chain reaches this node's no-deposit height
//! ([`StateInitError::SaplingNoDepositHeightRecordMissing`]), and otherwise records it.

use std::{fs, io, path::Path};

use zakura_chain::{block::Height, parameters::Network};

use crate::{service::non_finalized_state::reorg_guard::write_durably, StateInitError};

/// The file, in the state database's directory, that records the heights the chain was
/// validated under.
pub(crate) const FILE_NAME: &str = "ycash-pq-coinbase-heights";

/// The heights the rule reads: step 1, step 2 and the height from which FN-DSA-512 is active.
type Heights = (Option<Height>, Option<Height>, Option<Height>);

/// A record: the coinbase rule's [`Heights`], and the Sapling no-deposit height where the
/// record has it (`None`: a record written before the no-deposit rule, which says nothing
/// about it; `Some(None)`: recorded as none).
type Record = (Heights, Option<Option<Height>>);

/// A height as the record and the refusal spell it: the number, or `none`.
fn name(height: Option<Height>) -> String {
    height.map_or_else(|| "none".to_string(), |height| height.0.to_string())
}

/// The record's text: `<step 1> <step 2> <falcon>`, and ` <no-deposit>` when a no-deposit
/// height is set, each a height or `none`. Without one the record keeps the three-field form an
/// earlier build reads (a build before the no-deposit rule refuses a four-field record), and
/// a three-field record reads as no no-deposit height, which with none set decides nothing.
fn format(heights: Heights, no_deposit: Option<Height>) -> String {
    let heights = format!(
        "{} {} {}",
        name(heights.0),
        name(heights.1),
        name(heights.2)
    );
    match no_deposit {
        Some(no_deposit) => format!("{heights} {}\n", no_deposit.0),
        None => format!("{heights}\n"),
    }
}

/// Reads a record back; `None` for text that is not one. A record of two fields (written before
/// the Falcon height was recorded, never released) takes `falcon` as its third. A record of two
/// or three fields has no no-deposit height (written before that rule).
fn parse(text: &str, falcon: Option<Height>) -> Option<Record> {
    let height = |field: &str| match field {
        "none" => Some(None),
        number => number.parse().ok().map(|height| Some(Height(height))),
    };
    let fields: Vec<&str> = text.split_whitespace().collect();
    match fields.as_slice() {
        [step1, step2] => Some(((height(step1)?, height(step2)?, falcon), None)),
        [step1, step2, recorded] => {
            Some(((height(step1)?, height(step2)?, height(recorded)?), None))
        }
        [step1, step2, recorded, no_deposit] => Some((
            (height(step1)?, height(step2)?, height(recorded)?),
            Some(height(no_deposit)?),
        )),
        _ => None,
    }
}

/// The lowest of two heights where either is set.
fn lowest(a: Option<Height>, b: Option<Height>) -> Option<u32> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.0.min(b.0)),
        (Some(height), None) | (None, Some(height)) => Some(height.0),
        (None, None) => None,
    }
}

/// ycashd's `changedBelowTip`: did a height change, with a block of the node at or above the
/// smaller of the old and the new one, and at or above `from`? The genesis block is under
/// neither step.
fn changed_below(was: Option<Height>, now: Option<Height>, from: u32, highest: u32) -> bool {
    if was == now {
        return false;
    }
    match lowest(was, now) {
        Some(low) => highest >= low.max(from).max(1),
        None => false,
    }
}

/// Did the chain, with its highest block at `highest`, pass a height where the rule decides
/// differently under `was` and `now`? The Falcon height counts only from a step 1 height
/// (either one): below it the scheme is not asked.
fn changed(was: Heights, now: Heights, highest: u32) -> bool {
    changed_below(was.0, now.0, 0, highest)
        || changed_below(was.1, now.1, 0, highest)
        || lowest(was.0, now.0).is_some_and(|step1| changed_below(was.2, now.2, step1, highest))
}

/// Compares the heights of `network` with the ones recorded beside the state database at
/// `db_path`, whose highest block (the tip, or a restored non-finalized block beside it) is at
/// `highest`; `None` for a database with no block.
///
/// Returns the refusal where a changed height is at or below that block, or where the record is
/// missing and a step height is at or below it. Otherwise records the network's heights, if the
/// record is missing or differs, and returns `Ok`.
pub(crate) fn check_and_record(
    db_path: &Path,
    network: &Network,
    highest: Option<Height>,
) -> Result<(), StateInitError> {
    let path = db_path.join(FILE_NAME);
    // The Falcon height as the rule reads it (ycashd records the same): FN-DSA-512 is active
    // from the later of the Falcon and the PQREADY heights, and never without both.
    let falcon = match (
        network.pq_falcon_height(),
        network.pqready_activation_height(),
    ) {
        (Some(falcon), Some(pqready)) => Some(falcon.max(pqready)),
        _ => None,
    };
    let now = (
        network.pq_coinbase_step1_height(),
        network.pq_coinbase_step2_height(),
        falcon,
    );
    let no_deposit_now = network.sapling_no_deposit_height();
    let highest = highest.map_or(0, |height| height.0);
    let record: Option<Record> =
        match fs::read_to_string(&path) {
            Ok(text) => Some(parse(&text, now.2).ok_or_else(|| {
                StateInitError::PqCoinbaseHeightsRecord {
                    path: path.clone(),
                    source: format!("not a record of the heights: {text:?}").into(),
                }
            })?),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(StateInitError::PqCoinbaseHeightsRecord {
                    path,
                    source: error.into(),
                })
            }
        };

    // The record already says what this node runs with: the same coinbase heights, and the
    // same no-deposit height (none is written as the three-field form).
    if let Some((heights, no_deposit)) = record {
        if heights == now && no_deposit.unwrap_or(None) == no_deposit_now {
            return Ok(());
        }
    }
    let was = record.map(|(heights, _)| heights);
    match was {
        Some(was) if was == now => {}
        Some(was) => {
            if changed(was, now, highest) {
                return Err(StateInitError::PqCoinbaseHeightsChanged {
                    step1: name(now.0),
                    step1_was: name(was.0),
                    step2: name(now.1),
                    step2_was: name(was.1),
                    falcon: name(now.2),
                    falcon_was: name(was.2),
                    height: highest,
                    path: db_path.to_path_buf(),
                });
            }
        }
        // No record: a chain with no block above genesis, or none at or above a step height,
        // holds nothing the rule decided; any other chain was validated under heights this
        // node cannot know.
        None => {
            let reached = |height: Option<Height>| height.is_some_and(|h| highest >= h.0.max(1));
            if reached(now.0) || reached(now.1) {
                return Err(StateInitError::PqCoinbaseHeightsRecordMissing {
                    record: format(now, no_deposit_now).trim_end().to_string(),
                    height: highest,
                    path,
                    db_path: db_path.to_path_buf(),
                });
            }
        }
    }

    // The Sapling no-deposit height (ycashd's guard of it, after the coinbase heights').
    match record.and_then(|(_, no_deposit)| no_deposit) {
        Some(no_deposit_was) => {
            if changed_below(no_deposit_was, no_deposit_now, 0, highest) {
                return Err(StateInitError::SaplingNoDepositHeightChanged {
                    height_now: name(no_deposit_now),
                    height_was: name(no_deposit_was),
                    height: highest,
                    path: db_path.to_path_buf(),
                });
            }
        }
        // No record of it: a chain that reaches this node's height was not validated under it.
        None => {
            if let Some(no_deposit) = no_deposit_now.filter(|height| highest >= height.0.max(1)) {
                return Err(StateInitError::SaplingNoDepositHeightRecordMissing {
                    no_deposit: no_deposit.0,
                    height: highest,
                    path: db_path.to_path_buf(),
                });
            }
        }
    }

    // A database that is not on disk yet has no directory and no chain: nothing to record.
    if !db_path.is_dir() {
        return Ok(());
    }
    write_durably(&path, format(now, no_deposit_now).as_bytes()).map_err(|error| {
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

    /// Regtest with PQREADY at 8, the given step heights (an unset step 1 is PQREADY's) and the
    /// given Falcon height.
    fn network_with_falcon(step1: Option<u32>, step2: Option<u32>, falcon: Option<u32>) -> Network {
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
                pq_falcon: falcon,
                ..Default::default()
            },
            ..Default::default()
        })
    }

    fn network(step1: Option<u32>, step2: Option<u32>) -> Network {
        network_with_falcon(step1, step2, None)
    }

    fn check(dir: &Path, network: &Network, highest: Option<u32>) -> Result<(), String> {
        check_and_record(dir, network, highest.map(Height)).map_err(|error| error.to_string())
    }

    fn record(dir: &Path) -> Option<String> {
        fs::read_to_string(dir.join(FILE_NAME)).ok()
    }

    fn refusal(dir: &Path, heights: [&str; 6], height: u32) -> Result<(), String> {
        let [step1, was1, step2, was2, falcon, was_f] = heights;
        Err(format!(
            "The heights of the post-quantum coinbase rule have changed (step 1: {step1}, was \
             {was1}; step 2: {step2}, was {was2}; Falcon: {falcon}, was {was_f}) and this \
             node's chain (height {height}) has blocks validated under the old ones. You need \
             to rebuild the state database: stop the node, delete the state cache directory \
             {dir:?} and sync again"
        ))
    }

    #[test]
    fn the_record_round_trips() {
        for heights in [
            (None, None, None),
            (Some(Height(8)), None, Some(Height(0))),
            (Some(Height(20)), Some(Height(40)), Some(Height(30))),
        ] {
            for no_deposit in [Some(Height(40)), Some(Height(90))] {
                assert_eq!(
                    parse(&format(heights, no_deposit), None),
                    Some((heights, Some(no_deposit)))
                );
            }
            // No no-deposit height: the three-field form an earlier build reads.
            let text = format(heights, None);
            assert_eq!(text.split_whitespace().count(), 3, "{text:?}");
            assert_eq!(parse(&text, None), Some((heights, None)));
        }
        // The two-field record takes the network's Falcon height; it and the three-field record
        // (written before the no-deposit rule) have no no-deposit height.
        assert_eq!(
            parse("20 40\n", Some(Height(3))),
            Some(((Some(Height(20)), Some(Height(40)), Some(Height(3))), None))
        );
        assert_eq!(
            parse("20 40 3\n", None),
            Some(((Some(Height(20)), Some(Height(40)), Some(Height(3))), None))
        );
        for text in [
            "",
            "8",
            "8 x",
            "8 40 2 x",
            "8 40 2 1 1",
            "-1 none",
            "8 40 x",
        ] {
            assert_eq!(parse(text, None), None, "{text:?}");
        }
    }

    /// The first start records the heights; a restart with the same heights passes at any
    /// height; a restart with other heights passes while every block is below the smaller of
    /// the old and the new height, and is refused, with ycashd's first sentence, from there.
    #[test]
    fn changed_heights_are_refused_at_or_below_the_highest_block() {
        let dir = tempfile::tempdir().expect("a directory");
        let dir = dir.path();

        // A record of the step heights, written at a start below them.
        let stepped = network(Some(20), Some(40));
        assert_eq!(check(dir, &stepped, Some(19)), Ok(()));
        assert_eq!(record(dir).as_deref(), Some("20 40 none\n"));

        // The same heights: any height.
        for highest in [None, Some(0), Some(19), Some(40), Some(9_000)] {
            assert_eq!(check(dir, &stepped, highest), Ok(()));
        }

        // Step 2 moved from 40 to 60: fine below 40, refused from 40.
        let later = network(Some(20), Some(60));
        assert_eq!(
            check(dir, &later, Some(40)),
            refusal(dir, ["20", "20", "60", "40", "none", "none"], 40)
        );
        assert_eq!(record(dir).as_deref(), Some("20 40 none\n"));
        // Step 2 moved down to 30: the smaller height counts.
        assert_eq!(
            check(dir, &network(Some(20), Some(30)), Some(30)),
            refusal(dir, ["20", "20", "30", "40", "none", "none"], 30)
        );
        // Step 2 removed: refused from the old height.
        assert_eq!(
            check(dir, &network(Some(20), None), Some(41)),
            refusal(dir, ["20", "20", "none", "40", "none", "none"], 41)
        );
        // Step 1 moved while step 2 stays.
        assert_eq!(
            check(dir, &network(Some(10), Some(40)), Some(10)),
            refusal(dir, ["10", "20", "40", "40", "none", "none"], 10)
        );
        assert_eq!(check(dir, &later, Some(39)), Ok(()));
        assert_eq!(record(dir).as_deref(), Some("20 60 none\n"));

        // An empty database (and one that holds the genesis block only) takes any heights.
        for highest in [None, Some(0)] {
            assert_eq!(check(dir, &network(Some(8), Some(9)), highest), Ok(()));
            assert_eq!(check(dir, &later, highest), Ok(()));
        }

        // A record that cannot be read back stops the node, and says what to do.
        fs::write(dir.join(FILE_NAME), "garbage").expect("writes");
        let error = check(dir, &later, Some(1)).expect_err("refused");
        assert!(error.starts_with("cannot read or write the post-quantum coinbase heights record"));
        assert!(error.contains("Delete the file"), "{error}");
    }

    /// The Falcon height is recorded, and a change counts only where the chain holds a block at
    /// or above both the smaller Falcon height and a step 1 height (below step 1 the scheme is
    /// not asked).
    #[test]
    fn a_changed_falcon_height_is_refused_from_step1() {
        let dir = tempfile::tempdir().expect("a directory");
        let dir = dir.path();
        let falcon30 = network_with_falcon(Some(20), Some(40), Some(30));
        assert_eq!(check(dir, &falcon30, Some(5)), Ok(()));
        assert_eq!(record(dir).as_deref(), Some("20 40 30\n"));

        // Falcon moved from 30 to 25: blocks from 25 were judged under 30.
        let falcon25 = network_with_falcon(Some(20), Some(40), Some(25));
        assert_eq!(
            check(dir, &falcon25, Some(25)),
            refusal(dir, ["20", "20", "40", "40", "25", "30"], 25)
        );
        // Falcon removed: refused from 30.
        assert_eq!(
            check(dir, &network(Some(20), Some(40)), Some(30)),
            refusal(dir, ["20", "20", "40", "40", "none", "30"], 30)
        );
        // Falcon moved to 10, below step 1: only blocks from step 1 count.
        let falcon10 = network_with_falcon(Some(20), Some(40), Some(10));
        assert_eq!(
            check(dir, &falcon10, Some(20)),
            refusal(dir, ["20", "20", "40", "40", "10", "30"], 20)
        );
        assert_eq!(check(dir, &falcon10, Some(19)), Ok(()));
        assert_eq!(record(dir).as_deref(), Some("20 40 10\n"));

        // With no step 1 height (old or new) a Falcon change decides nothing.
        let dir2 = tempfile::tempdir().expect("a directory");
        let dir2 = dir2.path();
        let unset = Network::new_regtest(Default::default());
        assert_eq!(check(dir2, &unset, Some(500)), Ok(()));
        fs::write(dir2.join(FILE_NAME), "none none 3\n").expect("writes");
        assert_eq!(check(dir2, &unset, Some(500)), Ok(()));
    }

    /// A database with blocks and no record: a database from before the guard, or a copy that
    /// left the record out. Where no step height is at or below the highest block it starts
    /// and is recorded; otherwise it is refused with the record to write or the cache to delete.
    #[test]
    fn a_missing_record_is_recorded_or_refused_with_the_remedy() {
        let dir = tempfile::tempdir().expect("a directory");
        let dir = dir.path();

        // No step height (a public network today, Falcon at 0 or none): starts at any height and
        // writes the record, so a later missing record means a lost one.
        let unset = Network::new_regtest(Default::default());
        assert_eq!(check(dir, &unset, Some(500)), Ok(()));
        assert_eq!(record(dir).as_deref(), Some("none none none\n"));
        fs::remove_file(dir.join(FILE_NAME)).expect("removes");
        // A Falcon height of 0 (as on the public networks): FN-DSA-512 is active from PQREADY's
        // height (8 here), the later of the two; a step 1 above the chain decides nothing yet.
        let falcon0 = network_with_falcon(Some(600), None, Some(0));
        assert_eq!(check(dir, &falcon0, Some(500)), Ok(()));
        assert_eq!(record(dir).as_deref(), Some("600 none 8\n"));
        fs::remove_file(dir.join(FILE_NAME)).expect("removes");

        // Step heights above the highest block: nothing decided yet; recorded.
        let stepped = network(Some(20), Some(40));
        assert_eq!(check(dir, &stepped, Some(19)), Ok(()));
        assert_eq!(record(dir).as_deref(), Some("20 40 none\n"));
        fs::remove_file(dir.join(FILE_NAME)).expect("removes");

        // A step height at or below the highest block: refused, naming the record and the cache.
        for highest in [20, 39, 40, 1_000] {
            let error = check(dir, &stepped, Some(highest)).expect_err("refused");
            assert!(
                error.starts_with(
                    "The state database has no record of the heights of the post-quantum \
                     coinbase rule"
                ),
                "{error}"
            );
            assert!(error.contains("\"20 40 none\""), "{error}");
            assert!(error.contains(&format!("(height {highest})")), "{error}");
            assert_eq!(record(dir), None, "a refusal records nothing");
        }

        // The remedy for a copy from a node with the same heights: write the line, start.
        fs::write(dir.join(FILE_NAME), "20 40 none\n").expect("writes");
        assert_eq!(check(dir, &stepped, Some(1_000)), Ok(()));
    }

    /// Regtest with step 2 at 40, Yugen at 32 and the Sapling no-deposit height `w`.
    #[cfg(feature = "yugen")]
    fn network_with_no_deposit(w: Option<u32>) -> Network {
        Network::new_regtest(RegtestParameters {
            activation_heights: ConfiguredActivationHeights {
                overwinter: Some(1),
                sapling: Some(1),
                ycash: Some(1),
                blossom: Some(1),
                heartwood: Some(1),
                canopy: Some(1),
                vault: Some(16),
                yugen: Some(32),
                pq_coinbase_step2: Some(40),
                sapling_no_deposit: w,
                ..Default::default()
            },
            ..Default::default()
        })
    }

    /// The Sapling no-deposit height is the record's fourth field: a changed height is
    /// refused where the node holds a block at or above the smaller of the old and the new one
    /// (ycashd's guard), and accepted, and recorded, below it.
    #[cfg(feature = "yugen")]
    #[test]
    fn a_changed_no_deposit_height_is_refused_at_or_below_the_highest_block() {
        let dir = tempfile::tempdir().expect("a directory");
        let dir = dir.path();
        let changed = |now: &str, was: &str, height: u32| -> Result<(), String> {
            Err(format!(
                "The Sapling no-deposit height has changed ({now}, was {was}) and this node's \
                 chain (height {height}) has blocks validated under the old one. You need to \
                 rebuild the state database: stop the node, delete the state cache directory \
                 {dir:?} and sync again"
            ))
        };

        let w60 = network_with_no_deposit(Some(60));
        assert_eq!(check(dir, &w60, Some(10)), Ok(()));
        assert_eq!(record(dir).as_deref(), Some("16 40 none 60\n"));
        for highest in [None, Some(0), Some(59), Some(60), Some(9_000)] {
            assert_eq!(check(dir, &w60, highest), Ok(()));
        }

        // Moved up to 70: refused from 60, the smaller one.
        let w70 = network_with_no_deposit(Some(70));
        assert_eq!(check(dir, &w70, Some(60)), changed("70", "60", 60));
        // Moved down to 50: refused from 50.
        let w50 = network_with_no_deposit(Some(50));
        assert_eq!(check(dir, &w50, Some(50)), changed("50", "60", 50));
        // Removed: refused from the old height.
        let unset = network_with_no_deposit(None);
        assert_eq!(check(dir, &unset, Some(61)), changed("none", "60", 61));
        assert_eq!(record(dir).as_deref(), Some("16 40 none 60\n"));
        // Below the smaller height the change is accepted and recorded.
        assert_eq!(check(dir, &w70, Some(59)), Ok(()));
        assert_eq!(record(dir).as_deref(), Some("16 40 none 70\n"));
        // Removed below the chain: recorded in the three-field form an earlier build reads. Set
        // again where it was none: refused from the new height (the record has no no-deposit
        // height, so the chain there was not validated under one).
        assert_eq!(check(dir, &unset, Some(10)), Ok(()));
        assert_eq!(record(dir).as_deref(), Some("16 40 none\n"));
        let error = check(dir, &w60, Some(60)).expect_err("refused");
        assert!(
            error.starts_with("The state database has no record of the Sapling no-deposit height"),
            "{error}"
        );
        assert_eq!(check(dir, &w60, Some(59)), Ok(()));
        assert_eq!(record(dir).as_deref(), Some("16 40 none 60\n"));
    }

    /// With no no-deposit height the record keeps the three-field form, so an earlier build
    /// (whose parser takes two or three fields) can start on the same state; a four-field record
    /// that names no height is read as none and left as it is.
    #[cfg(feature = "yugen")]
    #[test]
    fn no_no_deposit_height_keeps_the_three_field_record() {
        let dir = tempfile::tempdir().expect("a directory");
        let dir = dir.path();
        let unset = network_with_no_deposit(None);
        assert_eq!(check(dir, &unset, Some(10)), Ok(()));
        let text = record(dir).expect("recorded");
        assert_eq!(text, "16 40 none\n");
        assert_eq!(text.split_whitespace().count(), 3);
        assert_eq!(check(dir, &unset, Some(900)), Ok(()));
        assert_eq!(record(dir).as_deref(), Some("16 40 none\n"));
        fs::write(dir.join(FILE_NAME), "16 40 none none\n").expect("writes");
        assert_eq!(check(dir, &unset, Some(900)), Ok(()));
        assert_eq!(
            record(dir).as_deref(),
            Some("16 40 none none\n"),
            "left as it is"
        );
    }

    /// A record written before the no-deposit rule (three fields) has no no-deposit
    /// height: where the chain reaches this node's height the node refuses to start; otherwise
    /// the height is recorded. With no height set nothing is refused.
    #[cfg(feature = "yugen")]
    #[test]
    fn a_record_without_the_no_deposit_height() {
        let dir = tempfile::tempdir().expect("a directory");
        let dir = dir.path();
        let w60 = network_with_no_deposit(Some(60));
        for highest in [60, 61, 5_000] {
            fs::write(dir.join(FILE_NAME), "16 40 none\n").expect("writes");
            assert_eq!(
                check(dir, &w60, Some(highest)),
                Err(format!(
                    "The state database has no record of the Sapling no-deposit height (it \
                     was written by a release without the rule), and its chain (height \
                     {highest}) reaches this node's no-deposit height (60), so its blocks \
                     there were not validated under the rule. You need to rebuild the state \
                     database: stop the node, delete the state cache directory {dir:?} and \
                     sync again"
                ))
            );
            assert_eq!(
                record(dir).as_deref(),
                Some("16 40 none\n"),
                "nothing recorded"
            );
        }
        assert_eq!(check(dir, &w60, Some(59)), Ok(()));
        assert_eq!(record(dir).as_deref(), Some("16 40 none 60\n"));

        // No height set: an old record is completed at any chain height.
        let unset = network_with_no_deposit(None);
        fs::write(dir.join(FILE_NAME), "16 40 none\n").expect("writes");
        assert_eq!(check(dir, &unset, Some(5_000)), Ok(()));
        assert_eq!(record(dir).as_deref(), Some("16 40 none\n"));
    }

    /// The record v1.9.0-ycash.beta6 wrote on the default (`fast`) Testnet is accepted past the
    /// no-deposit height and left as it is; a new directory gets the same bytes.
    #[cfg(feature = "ycash")]
    #[test]
    fn the_beta6_record_is_unchanged() {
        const BETA6: &str = "527008 535072 510400 536224\n";
        let fast = Network::new_default_testnet();
        let height = fast.sapling_no_deposit_height().expect("the height").0;

        let old = tempfile::tempdir().expect("a directory");
        fs::write(old.path().join(FILE_NAME), BETA6).expect("writes");
        for highest in [height - 1, height, height + 10_000] {
            assert_eq!(check(old.path(), &fast, Some(highest)), Ok(()));
            assert_eq!(record(old.path()).as_deref(), Some(BETA6));
        }

        let new = tempfile::tempdir().expect("a directory");
        assert_eq!(check(new.path(), &fast, Some(1)), Ok(()));
        assert_eq!(record(new.path()).as_deref(), Some(BETA6));
    }
}

// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE-MIT or https://www.opensource.org/licenses/mit-license.php .

//! Digest every column family of a stopped node's finalized state, and compare two states.
//!
//! ```text
//! cargo run --release -p zakura-state --example state_digest --features "ycash yugen" -- \
//!     [--jobs N] STATE [STATE]
//! ```
//!
//! `STATE` is the RocksDB directory itself (`<cache_dir>/state/v30/<network>`), or a report this
//! tool printed earlier, saved to a file. With one `STATE` the report goes to standard output.
//! With two, the tool compares them, family by family; for two directories it also names the
//! first rows that differ.
//!
//! Exit code 0: digested, or equal. 1: the states differ. 2: REFUSED, or an error; nothing is
//! known about the states.
//!
//! # What is compared
//!
//! Every column family found in the directory, known to this build or not, in key order: SHA-256
//! over the length and the bytes of each key and value. An absent family equals an empty one.
//! Rows that may legitimately differ between two nodes at one height are listed in
//! [`MAY_DIFFER`], with the reason. They are left out of the family's digest and get lines of
//! their own (`may-differ`), and a comparison reports them; they are never dropped in silence.
//! Only the value of such a row is excused: if one state lacks the row, the states differ.
//! The two states must have the same finalized height (`state.debug_stop_at_height`). Compare
//! states that were synced to that height; `rollback-state` leaves rows a sync does not write.
//!
//! # What is not compared
//!
//! - Blocks that are not finalized. The node keeps them outside the database, in
//!   `<cache_dir>/non_finalized_state`, and this tool does not look there.
//! - The node's own small files in the database directory, such as the format version, the
//!   post-quantum coinbase heights and the record of a refused reorganisation. Their content is
//!   printed (`file`), and a comparison says whether it differs, but the result does not count it.
//!
//! # What it does to the directory
//!
//! Nothing. The database is opened read-only, which creates, migrates and locks nothing. A
//! directory that a running node holds is REFUSED, and so is one that changed during the run.
//! After an unclean stop the write-ahead log is replayed into memory, so stop the node cleanly.
//!
//! The file uses only the crates `zakura-state` depends on, none of its own items, so that the
//! same file builds in an older tree. The directory's format does not depend on which build reads
//! it, either: one binary can read both sides.

#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::{self, Write as _},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::atomic::{AtomicUsize, Ordering},
    thread,
};

use rocksdb::{ColumnFamilyDescriptor, DBRawIterator, MergeOperands, Options, ReadOptions, DB};
use sha2::{Digest, Sha256};

/// The first line of a report. The number changes with the meaning of a digest.
const REPORT_HEADER: &str = "state-digest 1";

/// The family whose last row is the finalized tip: height (big-endian) to block hash.
const TIP_FAMILY: &str = "hash_by_height";

/// The one family that is written with a merge operator.
const BALANCE_FAMILY: &str = "balance_by_transparent_addr";
/// The name the node gives that operator; RocksDB checks it.
const BALANCE_MERGE_OPERATOR: &str = "fetch_add_balance_and_received";

/// How many differing rows are named for each family.
const NAMED_ROWS: u64 = 3;

/// The rows that may differ between two correct nodes at one finalized height: `(family, key,
/// reason)`. Every other row must be equal, and these must exist in both states or in neither.
///
/// The list is short on purpose. These were considered and are compared like every coin:
///
/// - `vct_upgrade_metadata` and `vct_sync_metadata`: they say from which height the commitment
///   roots, and up to which height no trees, were stored. If they differ, stored data differs.
/// - `pruning_metadata`: the pruning height, and from where the address indexes are missing. They
///   follow from the storage mode and the tip; compare nodes with the same storage mode.
/// - `header_*_v1` and `zakura_header_*`: they would record how and when a node learned its
///   headers, but the network stack that fills them is off on Ycash, so they must stay empty.
/// - `yed_undo`: node-local, but it follows from the last 4,096 blocks.
///
/// A state after an offline rollback is not always equal to one that was synced to that height, so
/// compare synced states only: `rollback-state` leaves the `ycash_transparent_pools` rows above
/// the new tip until new blocks replace them, and the oldest `yed_undo` rows are gone. The tool
/// shows both as differences.
const MAY_DIFFER: &[(&str, &[u8], &str)] = &[(
    "yed_rules",
    b"R",
    "the version of the YED rules in the build that wrote the last block (RULES_VERSION), \
     a stamp of the program and not of the chain",
)];

/// Rows counted and hashed in key order.
struct RowHasher {
    rows: u64,
    bytes: u64,
    sha256: Sha256,
}

impl RowHasher {
    fn new() -> Self {
        Self {
            rows: 0,
            bytes: 0,
            sha256: Sha256::new(),
        }
    }

    fn add(&mut self, key: &[u8], value: &[u8]) {
        for part in [key, value] {
            let len = part.len() as u64;
            self.sha256.update(len.to_le_bytes());
            self.sha256.update(part);
            self.bytes += len;
        }
        self.rows += 1;
    }

    fn finish(self) -> RowDigest {
        RowDigest {
            rows: self.rows,
            bytes: self.bytes,
            sha256: hex::encode(self.sha256.finalize()),
        }
    }
}

/// The digest of a set of rows.
#[derive(Clone, Debug, PartialEq, Eq)]
struct RowDigest {
    rows: u64,
    bytes: u64,
    sha256: String,
}

/// The digest of one column family.
#[derive(Clone, Debug, PartialEq, Eq)]
struct FamilyDigest {
    /// The rows that must be equal.
    strict: RowDigest,
    /// The rows that may differ, by [`key_label`].
    may_differ: BTreeMap<String, RowDigest>,
}

/// Everything a report says about one state.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Report {
    /// The files in the directory that are not RocksDB's, by name, with their content.
    files: BTreeMap<String, String>,
    /// The finalized tip, `<height> <hash>`.
    tip: String,
    families: BTreeMap<String, FamilyDigest>,
}

/// The name of a [`MAY_DIFFER`] key in a report.
fn key_label(key: &[u8]) -> String {
    format!("key={}", hex::encode(key))
}

/// The keys of `family` that are in [`MAY_DIFFER`].
fn may_differ_keys(family: &str) -> Vec<&'static [u8]> {
    MAY_DIFFER
        .iter()
        .filter(|(name, ..)| *name == family)
        .map(|(_, key, _)| *key)
        .collect()
}

/// Reads a big-endian height key of any width up to eight bytes.
fn be_height(key: &[u8]) -> Option<u64> {
    (key.len() <= 8).then(|| {
        key.iter()
            .fold(0, |acc, byte| (acc << 8) | u64::from(*byte))
    })
}

/// The node's merge operator for [`BALANCE_FAMILY`], on the stored bytes: balance (i64, little
/// endian) and received (u64, little endian; missing in old rows) are added, and the lower
/// address location, whose bytes sort like the location, is kept.
fn merge_balance(_: &[u8], existing: Option<&[u8]>, operands: &MergeOperands) -> Option<Vec<u8>> {
    let mut merged: Option<(i64, [u8; 8], u64)> = None;

    for row in existing.into_iter().chain(operands) {
        let balance = i64::from_le_bytes(row.get(..8)?.try_into().ok()?);
        let location: [u8; 8] = row.get(8..16)?.try_into().ok()?;
        let received = match row.get(16..24) {
            Some(received) => u64::from_le_bytes(received.try_into().ok()?),
            None => 0,
        };
        merged = Some(match merged {
            None => (balance, location, received),
            Some((old_balance, old_location, old_received)) => (
                old_balance.checked_add(balance)?,
                old_location.min(location),
                old_received.checked_add(received)?,
            ),
        });
    }

    merged.map(|(balance, location, received)| {
        [balance.to_le_bytes(), location, received.to_le_bytes()].concat()
    })
}

/// REFUSES `path` if another process holds the database lock.
///
/// This asks who holds the lock and does not take it.
#[cfg(unix)]
#[allow(unsafe_code)]
fn refuse_if_in_use(path: &Path) -> Result<(), String> {
    use std::os::fd::AsRawFd;

    let lock_path = path.join("LOCK");
    let lock_file = match fs::File::open(&lock_path) {
        Ok(file) => file,
        // Some copies leave the lock file out. Without it no running node uses the directory.
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(format!("cannot read {}: {error}", lock_path.display())),
    };

    // SAFETY: `flock` is a plain C struct for which all zeroes is a valid value.
    let mut query: libc::flock = unsafe { std::mem::zeroed() };
    // RocksDB holds an exclusive lock on the whole file (start 0, length 0).
    query.l_type = libc::F_WRLCK as libc::c_short;
    query.l_whence = libc::SEEK_SET as libc::c_short;

    // SAFETY: the descriptor is open for the whole call, and `query` is a valid, writable struct.
    // F_GETLK only fills it in; it takes no lock.
    let result = unsafe { libc::fcntl(lock_file.as_raw_fd(), libc::F_GETLK, &mut query) };
    if result == -1 {
        return Err(format!(
            "cannot find out whether {} is in use: {}",
            path.display(),
            io::Error::last_os_error()
        ));
    }
    if query.l_type != libc::F_UNLCK as libc::c_short {
        return Err(format!(
            "{} is in use by the running process {}. Stop that node, or digest a copy made \
             while it was stopped",
            path.display(),
            query.l_pid
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn refuse_if_in_use(path: &Path) -> Result<(), String> {
    Err(format!(
        "cannot find out whether {} is in use on this platform",
        path.display()
    ))
}

/// The files of a directory with their sizes, to notice a node that ran during the digest.
fn listing(path: &Path) -> Result<BTreeMap<PathBuf, u64>, String> {
    let read = || -> io::Result<BTreeMap<PathBuf, u64>> {
        fs::read_dir(path)?
            .map(|entry| {
                let entry = entry?;
                Ok((entry.path(), entry.metadata()?.len()))
            })
            .collect()
    };
    read().map_err(|error| format!("cannot list {}: {error}", path.display()))
}

/// The files in a database directory that RocksDB did not write, with their content on one line.
fn node_files(listing: &BTreeMap<PathBuf, u64>) -> Result<BTreeMap<String, String>, String> {
    let mut files = BTreeMap::new();
    for path in listing.keys() {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let of_rocksdb = ["CURRENT", "IDENTITY", "LOCK", "LOG"].contains(&&*name)
            || ["LOG.old.", "MANIFEST-", "OPTIONS-"]
                .iter()
                .any(|prefix| name.starts_with(prefix))
            || [".sst", ".log", ".blob", ".dbtmp"]
                .iter()
                .any(|suffix| name.ends_with(suffix));
        if of_rocksdb || !path.is_file() {
            continue;
        }
        let content = fs::read(path)
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?
            .escape_ascii()
            .to_string();
        files.insert(
            name.escape_default().to_string().replace(' ', "\\x20"),
            content,
        );
    }
    Ok(files)
}

/// A stopped state, opened read-only.
struct State {
    path: PathBuf,
    before: BTreeMap<PathBuf, u64>,
    families: BTreeSet<String>,
    db: DB,
    tip: (u64, String),
}

impl State {
    fn open(path: &Path) -> Result<Self, String> {
        if !path.is_dir() {
            return Err(format!("{} does not exist", path.display()));
        }
        if !path.join("CURRENT").is_file() {
            return Err(format!(
                "{} is not a state database: it has no file CURRENT. Name the RocksDB directory \
                 itself, <cache_dir>/state/v<format>/<network>",
                path.display()
            ));
        }
        refuse_if_in_use(path)?;
        let before = listing(path)?;

        let mut options = Options::default();
        options.create_if_missing(false);
        // Below the usual limit for one process, and two directories may be open.
        options.set_max_open_files(100);

        let open_error = |error| format!("cannot open {}: {error}", path.display());
        let families: BTreeSet<String> = DB::list_cf(&options, path)
            .map_err(open_error)?
            .into_iter()
            .collect();
        let descriptors = families.iter().map(|name| {
            let mut options = options.clone();
            if name == BALANCE_FAMILY {
                options.set_merge_operator_associative(BALANCE_MERGE_OPERATOR, merge_balance);
            }
            ColumnFamilyDescriptor::new(name, options)
        });
        let db = DB::open_cf_descriptors_read_only(&options, path, descriptors, false)
            .map_err(open_error)?;

        let mut state = Self {
            path: path.to_path_buf(),
            before,
            families,
            db,
            tip: Default::default(),
        };
        state.tip = state
            .read_tip()?
            .ok_or_else(|| format!("{} has no finalized tip: it holds no block", path.display()))?;
        Ok(state)
    }

    fn read_tip(&self) -> Result<Option<(u64, String)>, String> {
        let Some(mut rows) = self.iter(TIP_FAMILY)? else {
            return Ok(None);
        };
        rows.seek_to_last();
        let tip = match rows.item() {
            Some((height, hash)) => {
                let height = be_height(height)
                    .ok_or_else(|| format!("{TIP_FAMILY} has a key that is not a height"))?;
                // Block hashes are shown in reverse byte order.
                let hash = hash.iter().rev().copied().collect::<Vec<u8>>();
                Some((height, hex::encode(hash)))
            }
            None => None,
        };
        self.finished(TIP_FAMILY, &rows)?;
        Ok(tip)
    }

    /// An iterator over a family, not yet positioned; `None` if the family does not exist.
    fn iter(&self, family: &str) -> Result<Option<DBRawIterator<'_>>, String> {
        if !self.families.contains(family) {
            return Ok(None);
        }
        let handle = self
            .db
            .cf_handle(family)
            .ok_or_else(|| format!("{family} was listed but not opened"))?;
        let mut options = ReadOptions::default();
        options.set_total_order_seek(true);
        options.fill_cache(false);
        options.set_readahead_size(4 << 20);
        Ok(Some(self.db.raw_iterator_cf_opt(&handle, options)))
    }

    /// An iterator that became invalid has reached the end only if it has no error.
    fn finished(&self, family: &str, rows: &DBRawIterator<'_>) -> Result<(), String> {
        rows.status()
            .map_err(|error| format!("cannot read {family} in {}: {error}", self.path.display()))
    }

    fn digest_family(&self, family: &str) -> Result<FamilyDigest, String> {
        let mut strict = RowHasher::new();
        // A listed key gets its line even if the state has no such row.
        let mut may_differ: BTreeMap<&[u8], RowHasher> = may_differ_keys(family)
            .into_iter()
            .map(|key| (key, RowHasher::new()))
            .collect();

        if let Some(mut rows) = self.iter(family)? {
            rows.seek_to_first();
            while let Some((key, value)) = rows.item() {
                may_differ
                    .get_mut(key)
                    .unwrap_or(&mut strict)
                    .add(key, value);
                rows.next();
            }
            self.finished(family, &rows)?;
        }

        Ok(FamilyDigest {
            strict: strict.finish(),
            may_differ: may_differ
                .into_iter()
                .map(|(key, rows)| (key_label(key), rows.finish()))
                .collect(),
        })
    }

    fn report(&self, jobs: usize) -> Result<Report, String> {
        let names: Vec<&String> = self.families.iter().collect();
        let next = AtomicUsize::new(0);
        let mut families = BTreeMap::new();

        thread::scope(|scope| {
            let workers: Vec<_> = (0..jobs.clamp(1, names.len().max(1)))
                .map(|_| {
                    scope.spawn(|| {
                        let mut done = Vec::new();
                        while let Some(name) = names.get(next.fetch_add(1, Ordering::Relaxed)) {
                            done.push(((*name).clone(), self.digest_family(name)?));
                        }
                        Ok::<_, String>(done)
                    })
                })
                .collect();
            for worker in workers {
                families.extend(worker.join().map_err(|_| "a thread failed")??);
            }
            Ok::<_, String>(())
        })?;

        let files = node_files(&self.before)?;
        self.refuse_if_changed()?;

        Ok(Report {
            files,
            tip: format!("{} {}", self.tip.0, self.tip.1),
            families,
        })
    }

    fn refuse_if_changed(&self) -> Result<(), String> {
        refuse_if_in_use(&self.path)?;
        if listing(&self.path)? != self.before {
            return Err(format!(
                "{} changed while it was read. Is a node running on it?",
                self.path.display()
            ));
        }
        Ok(())
    }
}

impl Report {
    fn render(&self) -> String {
        let mut out = format!("{REPORT_HEADER}\ntip {}\n", self.tip);
        for (name, content) in &self.files {
            out += &format!("file {name} {content}\n");
        }
        for (name, family) in &self.families {
            out += &format!("family {name} {}\n", render_rows(&family.strict));
        }
        for (name, family) in &self.families {
            for (label, rows) in &family.may_differ {
                out += &format!(
                    "may-differ {name} {label} {} reason: {}\n",
                    render_rows(rows),
                    reason(name, label)
                );
            }
        }
        out += &format!("all-families {}\n", self.combined());
        out
    }

    /// One digest over every row that must be equal. Empty families do not count.
    fn combined(&self) -> String {
        let mut sha256 = Sha256::new();
        for (name, family) in &self.families {
            if family.strict.rows != 0 {
                sha256.update(format!("{name} {}\n", render_rows(&family.strict)));
            }
        }
        hex::encode(sha256.finalize())
    }

    /// Reads a report that [`Report::render`] wrote.
    fn parse(text: &str) -> Result<Self, String> {
        let mut lines = text.lines();
        if lines.next() != Some(REPORT_HEADER) {
            return Err(format!("its first line is not \"{REPORT_HEADER}\""));
        }
        let mut files = BTreeMap::new();
        let mut tip = None;
        let mut combined = None;
        let mut families: BTreeMap<String, FamilyDigest> = BTreeMap::new();

        for line in lines {
            let malformed = || format!("malformed line: {line}");
            let (kind, rest) = line.split_once(' ').ok_or_else(malformed)?;
            let words: Vec<&str> = rest.split(' ').collect();
            match kind {
                "file" => {
                    let (name, content) = rest.split_once(' ').ok_or_else(malformed)?;
                    files.insert(name.to_string(), content.to_string());
                }
                "tip" => tip = Some(rest.to_string()),
                "all-families" => combined = Some(rest.to_string()),
                "family" => {
                    let [name, rows @ ..] = &words[..] else {
                        return Err(malformed());
                    };
                    let strict = parse_rows(rows).ok_or_else(malformed)?;
                    let may_differ = BTreeMap::new();
                    families.insert(name.to_string(), FamilyDigest { strict, may_differ });
                }
                "may-differ" => {
                    let [name, label, rows @ ..] = &words[..] else {
                        return Err(malformed());
                    };
                    let rows = parse_rows(rows).ok_or_else(malformed)?;
                    families
                        .get_mut(*name)
                        .ok_or_else(malformed)?
                        .may_differ
                        .insert(label.to_string(), rows);
                }
                _ => return Err(malformed()),
            }
        }

        let report = Self {
            files,
            tip: tip
                .filter(|tip| tip_height(tip).is_some())
                .ok_or("it has no finalized tip")?,
            families,
        };
        // Also the mark of a complete report: it is the last line.
        if combined != Some(report.combined()) {
            return Err("it is cut short or was changed: the all-families line is wrong".into());
        }
        Ok(report)
    }
}

fn render_rows(digest: &RowDigest) -> String {
    format!(
        "rows={} bytes={} sha256={}",
        digest.rows, digest.bytes, digest.sha256
    )
}

fn parse_rows(words: &[&str]) -> Option<RowDigest> {
    Some(RowDigest {
        rows: words.first()?.strip_prefix("rows=")?.parse().ok()?,
        bytes: words.get(1)?.strip_prefix("bytes=")?.parse().ok()?,
        sha256: words.get(2)?.strip_prefix("sha256=")?.to_string(),
    })
}

fn reason(family: &str, label: &str) -> &'static str {
    MAY_DIFFER
        .iter()
        .find(|(name, key, _)| *name == family && key_label(key) == label)
        .map_or(
            "listed by another version of this tool",
            |(_, _, reason)| reason,
        )
}

/// The height in a report's tip.
fn tip_height(tip: &str) -> Option<u64> {
    tip.split(' ').next()?.parse().ok()
}

/// Compares two reports. Returns the text, and the families whose rows must be equal and are not.
fn compare(a: &Report, b: &Report) -> Result<(String, Vec<String>), String> {
    if tip_height(&a.tip) != tip_height(&b.tip) {
        return Err(format!(
            "the states have different finalized tips, {} and {}. Stop both nodes at one height \
             (state.debug_stop_at_height)",
            a.tip, b.tip
        ));
    }

    let empty = FamilyDigest {
        strict: RowHasher::new().finish(),
        may_differ: BTreeMap::new(),
    };
    let mut out = String::new();
    let mut different = Vec::new();
    let names: BTreeSet<&String> = a.families.keys().chain(b.families.keys()).collect();

    for name in &names {
        for (side, report) in [("A", a), ("B", b)] {
            if !report.families.contains_key(*name) {
                out += &format!("note       {name}: no such family in {side}, compared as empty\n");
            }
        }
        let a = a.families.get(*name).unwrap_or(&empty);
        let b = b.families.get(*name).unwrap_or(&empty);

        if a.strict == b.strict {
            out += &format!("equal      {name} rows={}\n", a.strict.rows);
        } else {
            out += &format!(
                "DIFFERENT  {name}\n    A {}\n    B {}\n",
                render_rows(&a.strict),
                render_rows(&b.strict)
            );
            different.push(name.to_string());
        }
    }

    // Kept apart from the families above, and always printed.
    let files: BTreeSet<&String> = a.files.keys().chain(b.files.keys()).collect();
    for name in files {
        let [a, b] = [a, b].map(|report| report.files.get(name).map_or("(no such file)", |c| c));
        out += &format!(
            "file       {name}: {}, not counted: A {a}, B {b}\n",
            if a == b { "same" } else { "differs" }
        );
    }
    for name in &names {
        let a = a.families.get(*name).unwrap_or(&empty);
        let b = b.families.get(*name).unwrap_or(&empty);
        let labels: BTreeSet<&String> = a.may_differ.keys().chain(b.may_differ.keys()).collect();
        for label in labels {
            let rows = |side: &FamilyDigest| {
                side.may_differ
                    .get(label)
                    .cloned()
                    .unwrap_or_else(|| RowHasher::new().finish())
            };
            let (a, b) = (rows(a), rows(b));
            let verdict = if a == b {
                "same"
            } else if a.rows == b.rows {
                "differs"
            } else {
                // The reason excuses another value, not a missing row.
                if !different.contains(*name) {
                    different.push(name.to_string());
                }
                "DIFFERENT, one state lacks the row"
            };
            out += &format!(
                "may-differ {name} {label}: {verdict}: A {}, B {}: {}\n",
                render_rows(&a),
                render_rows(&b),
                reason(name, label)
            );
        }
    }
    Ok((out, different))
}

/// Names the first rows of `family` that differ between two states, and counts the rest.
fn differing_rows(a: &State, b: &State, family: &str) -> Result<String, String> {
    let may_differ = may_differ_keys(family);
    let mut sides = [a.iter(family)?, b.iter(family)?];
    for side in sides.iter_mut().flatten() {
        side.seek_to_first();
    }

    let (mut only_a, mut only_b, mut changed) = (0u64, 0u64, 0u64);
    let mut out = String::new();
    loop {
        let [in_a, in_b] = sides.each_ref().map(|side| {
            side.as_ref()
                .and_then(|rows| rows.item())
                .map(|(key, value)| (key.to_vec(), value.to_vec()))
        });
        // The lowest key comes first. The side that is ahead of it has no such row.
        let keys = [&in_a, &in_b].map(|row| row.as_ref().map(|(key, _)| key));
        let Some(key) = keys.into_iter().flatten().min().cloned() else {
            break;
        };
        let has = keys.map(|side| side == Some(&key));
        let in_a = in_a.filter(|_| has[0]).map(|(_, value)| value);
        let in_b = in_b.filter(|_| has[1]).map(|(_, value)| value);

        let excused = has == [true, true] && may_differ.contains(&&key[..]);
        if in_a != in_b && !excused {
            let what = match has {
                [true, true] => {
                    changed += 1;
                    "changed"
                }
                [true, false] => {
                    only_a += 1;
                    "only in A"
                }
                _ => {
                    only_b += 1;
                    "only in B"
                }
            };
            if only_a + only_b + changed <= NAMED_ROWS {
                out += &format!("    {what}: key {}\n", hex::encode(&key));
                for (side, value) in [("A", in_a), ("B", in_b)] {
                    let Some(value) = value else { continue };
                    let shown = hex::encode(&value[..value.len().min(64)]);
                    let more = if value.len() > 64 { "..." } else { "" };
                    out += &format!("        {side} {} bytes: {shown}{more}\n", value.len());
                }
            }
        }

        for (side, has) in sides.iter_mut().zip(has) {
            if let (Some(rows), true) = (side.as_mut(), has) {
                rows.next();
            }
        }
    }
    for (state, side) in [a, b].into_iter().zip(&sides) {
        if let Some(rows) = side {
            state.finished(family, rows)?;
        }
    }

    Ok(format!(
        "DIFFERENT  {family}: {changed} rows changed, {only_a} only in A, {only_b} only in B\n{out}"
    ))
}

/// One side of a comparison.
struct Side {
    state: Option<State>,
    report: Report,
}

impl Side {
    fn load(path: &Path, jobs: usize) -> Result<Self, String> {
        if path.is_file() {
            let report = fs::read_to_string(path)
                .map_err(|error| error.to_string())
                .and_then(|text| Report::parse(&text))
                .map_err(|error| format!("{} is not a report: {error}", path.display()))?;
            return Ok(Self {
                state: None,
                report,
            });
        }
        let state = State::open(path)?;
        let report = state.report(jobs)?;
        Ok(Self {
            state: Some(state),
            report,
        })
    }
}

const USAGE: &str = "usage: state_digest [--jobs N] STATE [STATE]
STATE: a stopped node's database directory, <cache_dir>/state/v<format>/<network>,
or a file with a report this tool printed.
Compare states synced to one height, not one that rollback-state made: it leaves rows of
ycash_transparent_pools above the new tip until new blocks replace them.
Not compared: blocks that are not finalized; the node's own files are printed, not counted.";

/// Runs the tool. Returns true if there is nothing to compare or the states are equal.
fn run(args: impl IntoIterator<Item = String>, out: &mut impl io::Write) -> Result<bool, String> {
    let mut jobs = 4;
    let mut paths = Vec::new();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--jobs" => {
                jobs = args
                    .next()
                    .and_then(|value| value.parse().ok())
                    .filter(|jobs| *jobs > 0)
                    .ok_or(USAGE)?;
            }
            flag if flag.starts_with('-') => return Err(USAGE.to_string()),
            path => paths.push(PathBuf::from(path)),
        }
    }

    let mut print = |text: &str| {
        out.write_all(text.as_bytes())
            .map_err(|error| format!("cannot write the report: {error}"))
    };

    match &paths[..] {
        [path] => {
            print(&Side::load(path, jobs)?.report.render())?;
            Ok(true)
        }
        [path_a, path_b] => {
            let real = |path: &PathBuf| fs::canonicalize(path).ok();
            if real(path_a).is_some() && real(path_a) == real(path_b) {
                return Err(format!(
                    "{} and {} are the same",
                    path_a.display(),
                    path_b.display()
                ));
            }
            let a = Side::load(path_a, jobs)?;
            let b = Side::load(path_b, jobs)?;
            print(&format!(
                "A {}\nB {}\ntip A {}\ntip B {}\n",
                path_a.display(),
                path_b.display(),
                a.report.tip,
                b.report.tip
            ))?;
            let (text, different) = compare(&a.report, &b.report)?;
            print(&text)?;
            if different.is_empty() {
                print("result: EQUAL, except for what is printed as \"may-differ\" or \"file\"\n")?;
                return Ok(true);
            }
            if let (Some(a), Some(b)) = (&a.state, &b.state) {
                print("\nthe rows that differ:\n")?;
                for family in &different {
                    print(&differing_rows(a, b, family)?)?;
                }
            }
            print(&format!("result: DIFFERENT in {}\n", different.join(", ")))?;
            Ok(false)
        }
        _ => Err(USAGE.to_string()),
    }
}

fn main() -> ExitCode {
    let mut stdout = io::stdout().lock();
    match run(env::args().skip(1), &mut stdout) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(error) => {
            let _ = stdout.flush();
            eprintln!("REFUSED: {error}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    const FAMILIES: [&str; 5] = [
        TIP_FAMILY,
        "utxo_by_out_loc",
        "yugen_commitment",
        "yed_rules",
        BALANCE_FAMILY,
    ];
    const HOLD_LOCK: &str = "STATE_DIGEST_TEST_HOLD_LOCK";

    fn open_for_writing(path: &Path, families: &[&str]) -> DB {
        let mut options = Options::default();
        options.create_if_missing(true);
        options.create_missing_column_families(true);
        let descriptors = families.iter().map(|name| {
            let mut options = Options::default();
            if *name == BALANCE_FAMILY {
                options.set_merge_operator_associative(BALANCE_MERGE_OPERATOR, merge_balance);
            }
            ColumnFamilyDescriptor::new(*name, options)
        });
        DB::open_cf_descriptors(&options, path, descriptors).expect("the test state opens")
    }

    fn put(db: &DB, family: &str, key: &[u8], value: &[u8]) {
        let handle = db.cf_handle(family).expect("the family exists");
        db.put_cf(&handle, key, value).expect("the row is written");
    }

    fn balance(balance: i64, location: u8, received: u64) -> Vec<u8> {
        [balance.to_le_bytes(), [location; 8], received.to_le_bytes()].concat()
    }

    /// A small state with 200 coins, at height 7.
    fn new_state() -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let db = open_for_writing(dir.path(), &FAMILIES);
        put(&db, TIP_FAMILY, &[0, 0, 7], &[7; 32]);
        for coin in 0..200u8 {
            put(
                &db,
                "utxo_by_out_loc",
                &[0, 0, 7, 0, 0, 0, 0, coin],
                &[coin; 34],
            );
        }
        put(&db, "yugen_commitment", b"tip", &[1; 32]);
        put(&db, "yed_rules", b"R", &1u32.to_le_bytes());
        put(&db, BALANCE_FAMILY, b"address", &balance(5, 1, 9));
        dir
    }

    fn change(dir: &tempfile::TempDir, change: impl FnOnce(&DB)) {
        change(&open_for_writing(dir.path(), &FAMILIES));
    }

    fn run_on(paths: &[&Path]) -> (Result<bool, String>, String) {
        let mut out = Vec::new();
        let args = paths.iter().map(|path| path.display().to_string());
        let result = run(args, &mut out);
        (result, String::from_utf8(out).expect("reports are UTF-8"))
    }

    #[test]
    fn states_without_a_tip_are_refused() {
        let (a, b) = (new_state(), new_state());
        for dir in [&a, &b] {
            change(dir, |db| {
                let handle = db.cf_handle(TIP_FAMILY).expect("the family exists");
                db.delete_cf(&handle, [0, 0, 7])
                    .expect("the row is deleted");
            });
        }
        let error = run_on(&[a.path(), b.path()]).0.expect_err("no tip");
        assert!(error.contains("no finalized tip"), "{error}");

        let report = Report {
            files: BTreeMap::new(),
            tip: "none".to_string(),
            families: BTreeMap::new(),
        };
        assert!(Report::parse(&report.render()).is_err());
    }

    #[test]
    fn one_state_given_twice_is_refused() {
        let a = new_state();
        let again = a.path().join(".");
        let error = run_on(&[a.path(), &again]).0.expect_err("the same state");
        assert!(error.contains("are the same"), "{error}");
    }

    #[test]
    fn a_missing_row_is_never_excused() {
        let (a, b) = (new_state(), new_state());
        change(&b, |db| {
            let handle = db.cf_handle("yed_rules").expect("the family exists");
            db.delete_cf(&handle, b"R").expect("the row is deleted");
        });
        for paths in [[a.path(), b.path()], [b.path(), a.path()]] {
            let (result, text) = run_on(&paths);
            assert_eq!(result, Ok(false), "{text}");
            assert_eq!(last_line(&text), "result: DIFFERENT in yed_rules");
            assert!(text.contains("key 52"), "{text}");
        }
    }

    #[test]
    fn the_nodes_files_are_printed_and_not_counted() {
        let (a, b) = (new_state(), new_state());
        fs::write(a.path().join("version"), "30.8.0\n").expect("the file is written");
        fs::write(b.path().join("version"), "30.8.0\n").expect("the file is written");
        let name = "ycash-pq-coinbase-heights";
        fs::write(a.path().join(name), "16 40 none\n").expect("the file is written");
        let (result, text) = run_on(&[a.path(), b.path()]);
        assert_eq!(result, Ok(true), "{text}");
        assert!(text.contains("file       version: same"), "{text}");
        let line = format!("{name}: differs, not counted: A 16 40 none\\n, B (no such file)");
        assert!(text.contains(&line), "{text}");
        assert!(
            !text.contains("CURRENT") && !text.contains(".log"),
            "{text}"
        );
    }

    fn last_line(text: &str) -> &str {
        text.lines().last().unwrap_or_default()
    }

    #[test]
    fn equal_states_are_equal_and_untouched() {
        let (a, b) = (new_state(), new_state());
        let before = listing(a.path()).expect("the state is listed");
        let (result, text) = run_on(&[a.path(), b.path()]);
        assert_eq!(result, Ok(true), "{text}");
        assert_eq!(listing(a.path()).expect("the state is listed"), before);
    }

    #[test]
    fn one_changed_added_or_missing_row_names_its_family() {
        let coin = [0, 0, 7, 0, 0, 0, 0, 90];
        let a = new_state();

        let b = new_state();
        change(&b, |db| put(db, "utxo_by_out_loc", &coin, &[91; 34]));
        let (result, text) = run_on(&[a.path(), b.path()]);
        assert_eq!(result, Ok(false));
        assert_eq!(last_line(&text), "result: DIFFERENT in utxo_by_out_loc");
        assert!(text.contains("changed: key 000007000000005a"), "{text}");
        assert!(
            text.contains("1 rows changed, 0 only in A, 0 only in B"),
            "{text}"
        );

        let b = new_state();
        change(&b, |db| {
            let handle = db.cf_handle("utxo_by_out_loc").expect("the family exists");
            db.delete_cf(&handle, coin).expect("the row is deleted");
        });
        let (result, text) = run_on(&[a.path(), b.path()]);
        assert_eq!(result, Ok(false));
        assert!(
            text.contains("0 rows changed, 1 only in A, 0 only in B"),
            "{text}"
        );

        let b = new_state();
        change(&b, |db| put(db, "yugen_commitment", b"tiq", &[1; 32]));
        let (result, text) = run_on(&[a.path(), b.path()]);
        assert_eq!(result, Ok(false));
        assert_eq!(last_line(&text), "result: DIFFERENT in yugen_commitment");
        assert!(
            text.contains("0 rows changed, 0 only in A, 1 only in B"),
            "{text}"
        );
    }

    #[test]
    fn rows_that_may_differ_are_printed_and_do_not_count() {
        let (a, b) = (new_state(), new_state());
        change(&b, |db| put(db, "yed_rules", b"R", &2u32.to_le_bytes()));
        let (result, text) = run_on(&[a.path(), b.path()]);
        assert_eq!(result, Ok(true), "{text}");
        assert!(
            text.contains("may-differ yed_rules key=52: differs"),
            "{text}"
        );

        // Only the listed key is excused, not its family.
        change(&b, |db| put(db, "yed_rules", b"S", &[1]));
        let (result, text) = run_on(&[a.path(), b.path()]);
        assert_eq!(result, Ok(false));
        assert_eq!(last_line(&text), "result: DIFFERENT in yed_rules");
    }

    #[test]
    fn merged_balances_equal_written_ones() {
        let (a, b) = (new_state(), new_state());
        change(&a, |db| {
            put(db, BALANCE_FAMILY, b"address", &balance(3, 1, 12))
        });
        change(&b, |db| {
            let handle = db.cf_handle(BALANCE_FAMILY).expect("the family exists");
            for change in [balance(3, 2, 3), balance(-5, 1, 0)] {
                db.merge_cf(&handle, b"address", change)
                    .expect("the change is merged");
            }
        });
        let (result, text) = run_on(&[a.path(), b.path()]);
        assert_eq!(result, Ok(true), "{text}");
    }

    #[test]
    fn a_missing_family_equals_an_empty_one_only() {
        let a = new_state();
        let b = new_state();
        drop(open_for_writing(
            b.path(),
            &[&FAMILIES[..], &["new"]].concat(),
        ));
        let (result, text) = run_on(&[a.path(), b.path()]);
        assert_eq!(result, Ok(true), "{text}");
        assert!(text.contains("new: no such family in A"), "{text}");

        let db = open_for_writing(b.path(), &[&FAMILIES[..], &["new"]].concat());
        put(&db, "new", b"key", b"");
        drop(db);
        assert_eq!(run_on(&[a.path(), b.path()]).0, Ok(false));
    }

    #[test]
    fn a_saved_report_stands_for_its_state() {
        let (a, b) = (new_state(), new_state());
        let (_, report) = run_on(&[a.path()]);
        let saved = a.path().with_extension("report");
        fs::write(&saved, &report).expect("the report is saved");
        assert_eq!(run_on(&[&saved, b.path()]).0, Ok(true));

        change(&b, |db| put(db, "utxo_by_out_loc", b"more", b""));
        assert_eq!(run_on(&[&saved, b.path()]).0, Ok(false));

        fs::write(&saved, report.replace("rows=200", "rows=201")).expect("the report is saved");
        assert!(run_on(&[&saved, b.path()]).0.is_err());
        fs::remove_file(&saved).expect("the report is removed");
    }

    #[test]
    fn what_cannot_be_compared_is_refused() {
        let (a, b) = (new_state(), new_state());

        let missing = a.path().join("missing");
        let error = run_on(&[&missing])
            .0
            .expect_err("a missing directory is refused");
        assert!(error.contains("does not exist"), "{error}");
        assert!(!missing.exists());

        let empty = tempfile::tempdir().expect("a temporary directory");
        let error = run_on(&[empty.path()]).0.expect_err("not a state");
        assert!(error.contains("is not a state database"), "{error}");
        assert!(listing(empty.path()).expect("it is listed").is_empty());

        change(&b, |db| put(db, TIP_FAMILY, &[0, 0, 8], &[8; 32]));
        let error = run_on(&[a.path(), b.path()]).0.expect_err("other height");
        assert!(error.contains("different finalized tips"), "{error}");
    }

    /// Not a test by itself: the process that [`a_state_in_use_is_refused`] starts.
    #[test]
    fn hold_the_lock() {
        if let Some(path) = env::var_os(HOLD_LOCK) {
            let _db = open_for_writing(Path::new(&path), &FAMILIES);
            fs::write(Path::new(&path).with_extension("held"), "").expect("the sign is written");
            // Until the test ends this process.
            thread::sleep(std::time::Duration::from_secs(60));
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_state_in_use_is_refused() {
        let state = new_state();
        let held = state.path().with_extension("held");
        let mut holder = Command::new(env::current_exe().expect("this program has a path"))
            .args(["--exact", "tests::hold_the_lock"])
            .env(HOLD_LOCK, state.path())
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("the holder starts");
        for _ in 0..600 {
            if held.exists() {
                break;
            }
            thread::sleep(std::time::Duration::from_millis(50));
        }
        let result = run_on(&[state.path()]).0;
        holder.kill().expect("the holder ends");
        holder.wait().expect("the holder ends");
        fs::remove_file(&held).expect("the holder opened the state");

        let error = result.expect_err("a state in use is refused");
        assert!(
            error.contains(&format!("in use by the running process {}", holder.id())),
            "{error}"
        );
        assert_eq!(run_on(&[state.path()]).0, Ok(true));
    }
}

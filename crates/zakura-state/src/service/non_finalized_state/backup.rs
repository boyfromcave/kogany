use std::{
    collections::{BTreeMap, HashMap},
    fs::DirEntry,
    io::{self, ErrorKind},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use hex::ToHex;
use zakura_chain::{
    amount::{Amount, DeferredPoolBalanceChange},
    block::{self, Block, Height},
    serialization::ZcashSerialize,
};

use crate::{
    ContextuallyVerifiedBlock, IntoDisk, NonFinalizedState, SemanticallyVerifiedBlock,
    WatchReceiver, ZakuraDb,
};

#[cfg(not(test))]
use crate::service::write::validate_and_commit_non_finalized;

/// The minimum duration that Zebra will wait between updates to the non-finalized state backup cache.
pub(crate) const MIN_DURATION_BETWEEN_BACKUP_UPDATES: Duration = Duration::from_secs(5);

/// Accepts an optional path to the non-finalized state backup directory and a handle to the database.
///
/// Looks for blocks above the finalized tip height in the backup directory (if a path was provided) and
/// attempts to commit them to the non-finalized state.
///
/// Returns the resulting non-finalized state.
pub(super) fn restore_backup(
    mut non_finalized_state: NonFinalizedState,
    backup_dir_path: &Path,
    finalized_state: &ZakuraDb,
) -> NonFinalizedState {
    // kogany (beta3 R1): the state before the restore, for a restore the guard refuses.
    #[cfg(feature = "ycash")]
    let empty = non_finalized_state.clone();

    let mut store: BTreeMap<Height, Vec<SemanticallyVerifiedBlock>> = BTreeMap::new();

    for block in read_non_finalized_blocks_from_backup(backup_dir_path, finalized_state) {
        store.entry(block.height).or_default().push(block);
    }

    // kogany (S5): replayed blocks were committed before; `yellowback.test_fault` skips them.
    crate::service::yed::without_yed_test_fault(|| {
        restore_blocks(&mut non_finalized_state, store, finalized_state)
    });

    // kogany (beta3 R1): restored chains with the same work are ordered by tip hash, so the
    // best chain is settled against the best tip kept with the backup.
    #[cfg(feature = "ycash")]
    {
        non_finalized_state = super::reorg_guard::after_restore(
            non_finalized_state,
            empty,
            backup_dir_path,
            finalized_state,
        );
    }

    non_finalized_state
}

fn restore_blocks(
    non_finalized_state: &mut NonFinalizedState,
    store: BTreeMap<Height, Vec<SemanticallyVerifiedBlock>>,
    finalized_state: &ZakuraDb,
) {
    for (height, blocks) in store {
        for block in blocks {
            #[cfg(test)]
            let commit_result = if non_finalized_state
                .any_chain_contains(&block.block.header.previous_block_hash)
            {
                non_finalized_state.commit_block(block, finalized_state)
            } else {
                non_finalized_state.commit_new_chain(block, finalized_state)
            };

            #[cfg(not(test))]
            let commit_result =
                validate_and_commit_non_finalized(finalized_state, non_finalized_state, block);

            // Re-computes the block hash in case the hash from the filename is wrong.
            if let Err(commit_error) = commit_result {
                tracing::warn!(
                    ?commit_error,
                    ?height,
                    "failed to commit non-finalized block from backup directory"
                );
            }
        }
    }
}

/// Updates the non-finalized state backup cache by writing any blocks that are in the
/// non-finalized state but missing in the backup cache, and deleting any backup files
/// that are no longer present in the non-finalized state.
///
/// `backup_blocks` should be the current contents of the backup directory, obtained by
/// calling [`list_backup_dir_entries`] before the non-finalized state was updated.
///
/// This function performs blocking I/O and should be called from a blocking context,
/// or wrapped in [`tokio::task::spawn_blocking`].
pub(super) fn update_non_finalized_state_backup(
    backup_dir_path: &Path,
    non_finalized_state: &NonFinalizedState,
    mut backup_blocks: HashMap<block::Hash, PathBuf>,
) {
    // kogany: every chain holds its own copy of the blocks it shares with the others, and the
    // filter below takes a block for missing the second time it meets its hash (the first
    // meeting removed it from `backup_blocks`). So each block is looked at once. The Ycash build
    // writes the backup before every tip update (F-S5-7), not every five seconds: with a side
    // chain in the state each new block otherwise rewrote every block the chains share.
    #[cfg(feature = "ycash")]
    let mut seen = std::collections::HashSet::new();

    for block in non_finalized_state
        .chain_iter()
        .flat_map(|chain| chain.blocks.values())
        .filter(|_block| {
            #[cfg(feature = "ycash")]
            let first_copy = seen.insert(_block.hash);
            #[cfg(not(feature = "ycash"))]
            let first_copy = true;
            first_copy
        })
        // Remove blocks from `backup_blocks` that are present in the non-finalized state
        .filter(|block| backup_blocks.remove(&block.hash).is_none())
    {
        // This loop will typically iterate only once, but may write multiple blocks if it misses
        // some non-finalized state changes while waiting for I/O ops.
        write_backup_block(backup_dir_path, block);
    }

    // Remove any backup blocks that are not present in the non-finalized state
    for (_, outdated_backup_block_path) in backup_blocks {
        if let Err(delete_error) = std::fs::remove_file(outdated_backup_block_path) {
            tracing::warn!(?delete_error, "failed to delete backup block file");
        }
    }

    // kogany (beta3 R1): the best tip this backup was written for, for the next restore.
    #[cfg(feature = "ycash")]
    super::reorg_guard::persist_best_tip(backup_dir_path, non_finalized_state);
}

/// Updates the non-finalized state backup cache whenever the non-finalized state changes,
/// deleting any outdated backup files and writing any blocks that are in the non-finalized
/// state but missing in the backup cache.
pub(super) async fn run_backup_task(
    mut non_finalized_state_receiver: WatchReceiver<NonFinalizedState>,
    backup_dir_path: PathBuf,
) {
    let err = loop {
        let rate_limit = tokio::time::sleep(MIN_DURATION_BETWEEN_BACKUP_UPDATES);
        let backup_blocks: HashMap<block::Hash, PathBuf> = {
            let backup_dir_path = backup_dir_path.clone();
            tokio::task::spawn_blocking(move || list_backup_dir_entries(&backup_dir_path))
                .await
                .expect("failed to join blocking task when reading in backup task")
                .collect()
        };

        if let (Err(err), _) = tokio::join!(non_finalized_state_receiver.changed(), rate_limit) {
            break err;
        };

        let latest_non_finalized_state = non_finalized_state_receiver.cloned_watch_data();

        let backup_dir_path = backup_dir_path.clone();
        tokio::task::spawn_blocking(move || {
            update_non_finalized_state_backup(
                &backup_dir_path,
                &latest_non_finalized_state,
                backup_blocks,
            );
        })
        .await
        .expect("failed to join blocking task when writing in backup task");
    };

    tracing::warn!(
        ?err,
        "got recv error waiting on non-finalized state change, is Zakura shutting down?"
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct NonFinalizedBlockBackup {
    block: Arc<Block>,
    deferred_pool_balance_change: Amount,
}

impl From<&ContextuallyVerifiedBlock> for NonFinalizedBlockBackup {
    fn from(cv_block: &ContextuallyVerifiedBlock) -> Self {
        Self {
            block: cv_block.block.clone(),
            deferred_pool_balance_change: cv_block.chain_value_pool_change.deferred_amount(),
        }
    }
}

impl NonFinalizedBlockBackup {
    /// Encodes a [`NonFinalizedBlockBackup`] as a vector of bytes: the deferred pool balance
    /// change, then the block's network form (kogany: with its Yugen proof sidecar, if any).
    fn as_bytes(&self) -> Vec<u8> {
        let block_bytes = self
            .block
            .zcash_serialize_to_vec()
            .expect("verified block header version should be valid");

        let deferred_pool_balance_change_bytes =
            self.deferred_pool_balance_change.as_bytes().to_vec();

        [deferred_pool_balance_change_bytes, block_bytes].concat()
    }

    /// Constructs a new [`NonFinalizedBlockBackup`] from a vector of bytes.
    #[allow(clippy::unwrap_in_result)]
    fn from_bytes(bytes: Vec<u8>) -> Result<Self, io::Error> {
        let (deferred_pool_balance_change_bytes, block_bytes) = bytes
            .split_at_checked(size_of::<Amount>())
            .ok_or(io::Error::new(
                ErrorKind::InvalidInput,
                "input is too short",
            ))?;

        // kogany (beta6.1): `as_bytes` writes the block's network form, which carries the
        // Yugen proof sidecar after the transactions; read it back with the block. A block read
        // without it is refused `bad-yugen-bundle-proofs-missing` by the contextual check, so
        // every restart dropped the non-finalized Yugen blocks from the first bundle block on.
        // A file without a sidecar (every pre-Yugen block) reads as before.
        Ok(Self {
            block: Arc::new(
                Block::zcash_deserialize_with_sidecar(&mut &block_bytes[..])
                    .map_err(|err| io::Error::new(ErrorKind::InvalidData, err))?,
            ),
            deferred_pool_balance_change: Amount::from_bytes(
                deferred_pool_balance_change_bytes
                    .try_into()
                    .expect("slice from `split_at_checked()` should fit in [u8; 8]"),
            )
            .map_err(|err| io::Error::new(ErrorKind::InvalidData, err))?,
        })
    }
}

/// Writes a block to a file in the provided non-finalized state backup cache directory path.
fn write_backup_block(backup_dir_path: &Path, block: &ContextuallyVerifiedBlock) {
    let backup_block_file_name: String = block.hash.encode_hex();
    let backup_block_file_path = backup_dir_path.join(backup_block_file_name);
    let non_finalized_block_backup: NonFinalizedBlockBackup = block.into();

    if let Err(err) = std::fs::write(
        backup_block_file_path,
        non_finalized_block_backup.as_bytes(),
    ) {
        tracing::warn!(?err, "failed to write non-finalized state backup block");
    }
}

/// Writes a semantically verified block to the non-finalized backup cache format.
///
/// This is used by offline finalized-state rollback, where blocks have already been
/// finalized and are being moved back into the non-finalized restore window.
pub(crate) fn write_semantically_verified_backup_block(
    backup_dir_path: &Path,
    block: &SemanticallyVerifiedBlock,
) -> io::Result<PathBuf> {
    std::fs::create_dir_all(backup_dir_path)?;

    let backup_block_file_name: String = block.hash.encode_hex();
    let backup_block_file_path = backup_dir_path.join(backup_block_file_name);
    let non_finalized_block_backup = NonFinalizedBlockBackup {
        block: block.block.clone(),
        deferred_pool_balance_change: block
            .deferred_pool_balance_change
            .map(|change| change.value())
            .unwrap_or_default(),
    };

    std::fs::write(
        &backup_block_file_path,
        non_finalized_block_backup.as_bytes(),
    )?;

    Ok(backup_block_file_path)
}

/// Reads blocks from the provided non-finalized state backup directory path.
///
/// Returns any blocks that are valid and not present in the finalized state.
fn read_non_finalized_blocks_from_backup<'a>(
    backup_dir_path: &Path,
    finalized_state: &'a ZakuraDb,
) -> impl Iterator<Item = SemanticallyVerifiedBlock> + 'a {
    list_backup_dir_entries(backup_dir_path)
        // It's okay to leave the file here, the backup task will delete it as long as
        // the block is not added to the non-finalized state.
        .filter(|&(block_hash, _)| finalized_state.height(block_hash).is_none())
        .filter_map(|(block_hash, file_path)| match std::fs::read(file_path) {
            Ok(block_bytes) => Some((block_hash, block_bytes)),
            Err(err) => {
                tracing::warn!(?err, "failed to open non-finalized state backup block file");
                None
            }
        })
        .filter_map(|(expected_block_hash, backup_block_file_contents)| {
            match NonFinalizedBlockBackup::from_bytes(backup_block_file_contents) {
                Ok(NonFinalizedBlockBackup {
                    block,
                    deferred_pool_balance_change,
                }) if block.coinbase_height().is_some() => {
                    #[allow(unused_mut)]
                    let mut block = SemanticallyVerifiedBlock::from(block)
                        .with_deferred_pool_balance_change(Some(DeferredPoolBalanceChange::new(
                            deferred_pool_balance_change,
                        )));
                    // kogany (Yugen): a backup block passed this node's contextual check.
                    #[cfg(feature = "yugen")]
                    {
                        block.yugen_leaf_proofs = crate::request::YugenLeafProofs::Trusted;
                    }
                    if block.hash != expected_block_hash {
                        tracing::warn!(
                            block_hash = ?block.hash,
                            ?expected_block_hash,
                            "wrong block hash in file name"
                        );
                    }
                    Some(block)
                }
                Ok(block) => {
                    tracing::warn!(
                        ?block,
                        "invalid non-finalized backup block, missing coinbase height"
                    );
                    None
                }
                Err(err) => {
                    tracing::warn!(
                        ?err,
                        "failed to deserialize non-finalized backup data into block"
                    );
                    None
                }
            }
        })
}

/// Accepts a backup directory path, opens the directory, converts its entries
/// filenames to block hashes, and deletes any entries with invalid file names.
///
/// # Panics
///
/// If the provided path cannot be opened as a directory.
/// See [`read_backup_dir`] for more details.
pub(super) fn list_backup_dir_entries(
    backup_dir_path: &Path,
) -> impl Iterator<Item = (block::Hash, PathBuf)> {
    read_backup_dir(backup_dir_path).filter_map(process_backup_dir_entry)
}

/// Accepts a backup directory path and opens the directory.
///
/// Returns an iterator over all [`DirEntry`]s in the directory that are successfully read.
///
/// # Panics
///
/// If the provided path cannot be opened as a directory.
fn read_backup_dir(backup_dir_path: &Path) -> impl Iterator<Item = DirEntry> {
    std::fs::read_dir(backup_dir_path)
        .expect("failed to read non-finalized state backup directory")
        .filter_map(|entry| match entry {
            Ok(entry) => Some(entry),
            Err(io_err) => {
                tracing::warn!(
                    ?io_err,
                    "failed to read DirEntry in non-finalized state backup dir"
                );

                None
            }
        })
}

/// Accepts a [`DirEntry`] from the non-finalized state backup directory and
/// parses the filename into a block hash.
///
/// Returns the block hash and the file path if successful, or
/// returns None and deletes the file at the entry path otherwise.
fn process_backup_dir_entry(entry: DirEntry) -> Option<(block::Hash, PathBuf)> {
    let delete_file = || {
        if let Err(delete_error) = std::fs::remove_file(entry.path()) {
            tracing::warn!(?delete_error, "failed to delete backup block file");
        }
    };

    let block_file_name = match entry.file_name().into_string() {
        Ok(block_hash) => block_hash,
        Err(err) => {
            tracing::warn!(
                ?err,
                "failed to convert OsString to String, attempting to delete file"
            );

            delete_file();
            return None;
        }
    };

    let block_hash: block::Hash = match block_file_name.parse() {
        Ok(block_hash) => block_hash,
        Err(err) => {
            tracing::warn!(
                ?err,
                "failed to parse hex-encoded block hash from file name, attempting to delete file"
            );

            delete_file();
            return None;
        }
    };

    Some((block_hash, entry.path()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// kogany (beta6.1): a backup file holds the block's network form, so it keeps the Yugen
    /// proof sidecar, and reading the file gives the sidecar back. beta6 read the file without
    /// it and every restart refused the first non-finalized bundle block
    /// (`bad-yugen-bundle-proofs-missing`, testnet-yb-fast height 513,815). The block's
    /// committed bytes and hash are unchanged by the round trip.
    #[test]
    fn a_backup_block_keeps_its_yugen_proof_sidecar() {
        let doc: serde_json::Value = serde_json::from_slice(
            &std::fs::read(
                Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/yugen/yv/blocks.json"),
            )
            .unwrap(),
        )
        .unwrap();
        let mut with_sidecar = 0;
        for vector in doc["blocks"].as_array().unwrap() {
            let network = hex::decode(vector["network_encoding"].as_str().unwrap()).unwrap();
            let disk = hex::decode(vector["disk_encoding"].as_str().unwrap()).unwrap();
            let block =
                Arc::new(Block::zcash_deserialize_with_sidecar(&mut network.as_slice()).unwrap());
            with_sidecar += usize::from(!block.yugen_proofs.is_empty());

            let backup = NonFinalizedBlockBackup {
                block: block.clone(),
                deferred_pool_balance_change: Amount::try_from(7).unwrap(),
            };
            let bytes = backup.as_bytes();
            // The network form (a vector's trailing bytes that are no sidecar are not kept).
            assert_eq!(
                &bytes[size_of::<Amount>()..],
                block.zcash_serialize_to_vec().unwrap().as_slice()
            );
            let read = NonFinalizedBlockBackup::from_bytes(bytes).unwrap();
            assert_eq!(read, backup, "{}", vector["name"]);
            assert_eq!(read.block.yugen_proofs, block.yugen_proofs);
            assert_eq!(read.block.hash(), block.hash());
            let mut committed = Vec::new();
            read.block
                .zcash_serialize_without_sidecar(&mut committed)
                .unwrap();
            assert_eq!(committed, disk, "{}", vector["name"]);
        }
        assert!(with_sidecar > 0, "the vectors carry sidecars");
    }
}

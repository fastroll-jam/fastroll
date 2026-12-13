//! Tests that a state commit reaches the DB in one write, all of it when the commit succeeds and none of it when it fails.
use fr_common::{StateKey, STATE_KEY_SIZE};
use fr_config::{
    StorageConfig, MERKLE_LEAF_PATHS_CF_NAME, MERKLE_LEAF_PATHS_DB_CACHE_SIZE,
    MERKLE_NODES_CF_NAME, MERKLE_NODES_DB_CACHE_SIZE, STATE_CACHE_SIZE, STATE_CF_NAME,
    STATE_DB_CACHE_SIZE,
};
use fr_db::core::core_db::CoreDB;
use fr_state::{
    cache::StateCache, error::StateManagerError, manager::StateManager, state_db::StateDB,
};
use fr_state_merkle_v2::merkle_db::MerkleDB;
use std::{error::Error, sync::Arc};
use tempfile::{tempdir, TempDir};

/// Column family that the DB does not have, so the `StateDB` writes of a commit cannot be made.
const MISSING_STATE_CF_NAME: &str = "missing_state_cf";

/// Returns a new DB, with the DB directory that must outlive it.
fn new_core_db() -> Result<(TempDir, Arc<CoreDB>), Box<dyn Error>> {
    let temp_dir = tempdir()?;
    let core_db = Arc::new(CoreDB::open(
        temp_dir.path().join("test_db"),
        StorageConfig::rocksdb_opts(),
        StorageConfig::cf_descriptors(),
    )?);
    Ok((temp_dir, core_db))
}

/// Returns a state manager with empty caches on `core_db`, whose `StateDB` uses the column family `state_cf_name`.
fn new_state_manager(core_db: Arc<CoreDB>, state_cf_name: &'static str) -> StateManager {
    let state_db = StateDB::new(core_db.clone(), state_cf_name, STATE_DB_CACHE_SIZE);
    let merkle_db = MerkleDB::new(
        core_db,
        MERKLE_NODES_CF_NAME,
        MERKLE_LEAF_PATHS_CF_NAME,
        MERKLE_NODES_DB_CACHE_SIZE,
        MERKLE_LEAF_PATHS_DB_CACHE_SIZE,
    );
    StateManager::new(state_db, merkle_db, StateCache::new(STATE_CACHE_SIZE))
}

/// Returns a state key and a value of 33 octets, one more than a leaf embeds, so that a commit of them has a `StateDB` write.
fn state_entry_with_state_db_write() -> (StateKey, Vec<u8>) {
    (StateKey::new([1u8; STATE_KEY_SIZE]), vec![7u8; 33])
}

#[tokio::test]
async fn test_commit_writes_state_entry_that_manager_with_empty_caches_reads(
) -> Result<(), Box<dyn Error>> {
    let (_temp_dir, core_db) = new_core_db()?;
    let state_manager = new_state_manager(core_db.clone(), STATE_CF_NAME);
    let (state_key, state_value) = state_entry_with_state_db_write();
    state_manager
        .add_raw_state_entry(&state_key, state_value.clone())
        .await?;

    state_manager.commit_dirty_cache().await?;

    // A second manager on the same DB has empty caches, so it reads the leaf path, the leaf and the value from the DB
    let state_manager_with_empty_caches = new_state_manager(core_db, STATE_CF_NAME);
    assert_eq!(
        state_manager_with_empty_caches
            .get_raw_state_entry_from_db(&state_key)
            .await?,
        Some(state_value)
    );
    Ok(())
}

#[tokio::test]
async fn test_commit_that_cannot_write_state_db_leaves_merkle_trie_unchanged(
) -> Result<(), Box<dyn Error>> {
    let (_temp_dir, core_db) = new_core_db()?;
    let state_manager = new_state_manager(core_db, MISSING_STATE_CF_NAME);
    let (state_key, state_value) = state_entry_with_state_db_write();
    let merkle_root_before_commit = state_manager.merkle_root().await?;
    state_manager
        .add_raw_state_entry(&state_key, state_value.clone())
        .await?;

    let commit_result = state_manager.commit_dirty_cache().await;

    assert!(matches!(
        commit_result,
        Err(StateManagerError::CachedDBError(_))
    ));
    assert_eq!(
        state_manager.merkle_root().await?,
        merkle_root_before_commit
    );
    // The trie holds no leaf for the key
    assert_eq!(
        state_manager
            .get_raw_state_entry_from_db(&state_key)
            .await?,
        None
    );
    // The dirty entry is still there for the caller to roll back
    assert_eq!(
        state_manager.get_raw_state_entry(&state_key).await?,
        Some(state_value)
    );
    Ok(())
}

//! Tests that a commit writes the net change of an account entry against the DB, whatever order a block adds and removes the entry in.
use fr_common::{Hash32, MerkleRoot, Octets, PreimagesKey, ServiceId};
use fr_state::{
    cache::StateMut, error::StateManagerError, manager::StateManager,
    test_utils::init_db_and_manager, types::AccountPreimagesEntry,
};
use std::error::Error;
use tempfile::{tempdir, TempDir};

const SERVICE_ID: ServiceId = 7;

fn preimages_key(octet: u8) -> PreimagesKey {
    Hash32::new([octet; 32])
}

fn preimages_entry(octet: u8) -> AccountPreimagesEntry {
    AccountPreimagesEntry {
        value: Octets::from_vec(vec![octet; 4]),
    }
}

/// Returns a state manager on a new DB, with the DB directory that must outlive it.
fn new_state_manager() -> (TempDir, StateManager) {
    let temp_dir = tempdir().unwrap();
    let (_, state_manager) = init_db_and_manager(temp_dir.path().join("test_db"));
    (temp_dir, state_manager)
}

async fn add_preimages_entry(
    state_manager: &StateManager,
    key_octet: u8,
    value_octet: u8,
) -> Result<(), StateManagerError> {
    state_manager
        .add_account_preimages_entry(
            SERVICE_ID,
            &preimages_key(key_octet),
            preimages_entry(value_octet),
        )
        .await
}

async fn remove_preimages_entry(
    state_manager: &StateManager,
    key_octet: u8,
) -> Result<(), StateManagerError> {
    state_manager
        .with_mut_account_preimages_entry(
            StateMut::Remove,
            SERVICE_ID,
            &preimages_key(key_octet),
            |_| Ok::<(), StateManagerError>(()),
        )
        .await
}

/// Returns the state root of a new DB that holds exactly `entries`, added and committed at once.
/// Each item is the octet of a preimages key and the octet of its value.
async fn state_root_of_committed_entries(
    entries: &[(u8, u8)],
) -> Result<MerkleRoot, Box<dyn Error>> {
    let (_temp_dir, state_manager) = new_state_manager();
    for &(key_octet, value_octet) in entries {
        add_preimages_entry(&state_manager, key_octet, value_octet).await?;
    }
    state_manager.commit_dirty_cache().await?;
    Ok(state_manager.merkle_root().await?)
}

#[tokio::test]
async fn test_commit_skips_entry_added_then_removed_in_block() -> Result<(), Box<dyn Error>> {
    let (_temp_dir, state_manager) = new_state_manager();
    add_preimages_entry(&state_manager, 1, 1).await?;
    state_manager.commit_dirty_cache().await?;

    // The DB holds no value for key 2, which the block adds and then removes
    add_preimages_entry(&state_manager, 2, 2).await?;
    remove_preimages_entry(&state_manager, 2).await?;
    add_preimages_entry(&state_manager, 3, 3).await?;
    state_manager.commit_dirty_cache().await?;

    assert_eq!(
        state_manager.merkle_root().await?,
        state_root_of_committed_entries(&[(1, 1), (3, 3)]).await?
    );
    Ok(())
}

#[tokio::test]
async fn test_commit_updates_committed_entry_removed_then_added_in_block(
) -> Result<(), Box<dyn Error>> {
    let (_temp_dir, state_manager) = new_state_manager();
    add_preimages_entry(&state_manager, 1, 1).await?;
    add_preimages_entry(&state_manager, 2, 2).await?;
    state_manager.commit_dirty_cache().await?;

    // The DB holds key 1, which the block removes and then adds again with another value
    remove_preimages_entry(&state_manager, 1).await?;
    add_preimages_entry(&state_manager, 1, 3).await?;
    state_manager.commit_dirty_cache().await?;

    assert_eq!(
        state_manager.merkle_root().await?,
        state_root_of_committed_entries(&[(1, 3), (2, 2)]).await?
    );
    // The clean entries are dropped, so the value is read from the DB
    state_manager.clear_state_cache();
    let readded_entry = state_manager
        .get_account_preimages_entry(SERVICE_ID, &preimages_key(1))
        .await?;
    assert_eq!(readded_entry, Some(preimages_entry(3)));
    Ok(())
}

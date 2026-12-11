//! Tests that the state cache keeps the prior value of an account entry that a block adds or removes, for `get_account_*_clean` and for a rollback.
use fr_common::{Hash32, Octets, PreimagesKey, ServiceId};
use fr_state::{
    cache::StateMut, error::StateManagerError, manager::StateManager,
    test_utils::init_db_and_manager, types::AccountPreimagesEntry,
};
use std::error::Error;
use tempfile::{tempdir, TempDir};

const SERVICE_ID: ServiceId = 7;

fn preimages_key() -> PreimagesKey {
    Hash32::new([1; 32])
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

async fn remove_preimages_entry(state_manager: &StateManager) -> Result<(), StateManagerError> {
    state_manager
        .with_mut_account_preimages_entry(StateMut::Remove, SERVICE_ID, &preimages_key(), |_| {
            Ok::<(), StateManagerError>(())
        })
        .await
}

#[tokio::test]
async fn test_clean_read_of_entry_added_in_block() -> Result<(), Box<dyn Error>> {
    let (_temp_dir, state_manager) = new_state_manager();
    state_manager
        .add_account_preimages_entry(SERVICE_ID, &preimages_key(), preimages_entry(1))
        .await?;

    let clean = state_manager
        .get_account_preimages_entry_clean(SERVICE_ID, &preimages_key())
        .await?;
    assert_eq!(clean, None);
    let posterior = state_manager
        .get_account_preimages_entry(SERVICE_ID, &preimages_key())
        .await?;
    assert_eq!(posterior, Some(preimages_entry(1)));
    Ok(())
}

#[tokio::test]
async fn test_clean_read_of_entry_added_then_removed_in_block() -> Result<(), Box<dyn Error>> {
    let (_temp_dir, state_manager) = new_state_manager();
    state_manager
        .add_account_preimages_entry(SERVICE_ID, &preimages_key(), preimages_entry(1))
        .await?;
    remove_preimages_entry(&state_manager).await?;

    let clean = state_manager
        .get_account_preimages_entry_clean(SERVICE_ID, &preimages_key())
        .await?;
    assert_eq!(clean, None);
    Ok(())
}

#[tokio::test]
async fn test_clean_read_of_committed_entry_removed_then_added_in_block(
) -> Result<(), Box<dyn Error>> {
    let (_temp_dir, state_manager) = new_state_manager();
    state_manager
        .add_account_preimages_entry(SERVICE_ID, &preimages_key(), preimages_entry(1))
        .await?;
    state_manager.commit_dirty_cache().await?;

    remove_preimages_entry(&state_manager).await?;
    state_manager
        .add_account_preimages_entry(SERVICE_ID, &preimages_key(), preimages_entry(2))
        .await?;

    let clean = state_manager
        .get_account_preimages_entry_clean(SERVICE_ID, &preimages_key())
        .await?;
    assert_eq!(clean, Some(preimages_entry(1)));
    let posterior = state_manager
        .get_account_preimages_entry(SERVICE_ID, &preimages_key())
        .await?;
    assert_eq!(posterior, Some(preimages_entry(2)));
    Ok(())
}

#[tokio::test]
async fn test_rollback_of_entry_added_then_removed_in_block() -> Result<(), Box<dyn Error>> {
    let (_temp_dir, state_manager) = new_state_manager();
    state_manager
        .add_account_preimages_entry(SERVICE_ID, &preimages_key(), preimages_entry(1))
        .await?;
    remove_preimages_entry(&state_manager).await?;
    state_manager.rollback_dirty_cache();

    let entry = state_manager
        .get_account_preimages_entry(SERVICE_ID, &preimages_key())
        .await?;
    assert_eq!(entry, None);
    Ok(())
}

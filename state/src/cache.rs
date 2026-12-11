#![allow(dead_code)]
use crate::{
    error::StateManagerError,
    state_utils::{StateComponent, StateEntryType},
};
use fr_common::StateKey;
use mini_moka::sync::{Cache, ConcurrentCacheExt};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard},
};

/// Kind of state mutation that an STF requests from `StateManager` (e.g. `with_mut_timeslot(StateMut::Update, ...)`).
#[derive(Debug, Clone, PartialEq)]
pub enum StateMut {
    Add,
    Update,
    Remove,
}

/// Change of a state entry since the last commit, which a commit writes to the DB and the Merkle trie.
///
/// The variant is the mutation that an STF requested last, except that an added entry stays `Add` when it is updated before the commit.
/// It is not the net change against the DB (e.g. an entry removed and added again since the last commit is `Add`).
#[derive(Debug, Clone)]
pub enum StateEntryChange {
    /// The entry is added with this posterior value.
    Add(Arc<StateEntryType>),
    /// The entry is updated to this posterior value.
    Update(Arc<StateEntryType>),
    /// The entry is removed, so it has no posterior value.
    Remove,
}

impl StateEntryChange {
    /// Returns the posterior value of the entry, or `None` when the entry is removed.
    pub(crate) fn posterior_value(&self) -> Option<&Arc<StateEntryType>> {
        match self {
            Self::Add(value) | Self::Update(value) => Some(value),
            Self::Remove => None,
        }
    }
}

/// Dirty entry of `StateCache`, which pairs the change of a state entry since the last commit with its value in the DB.
/// It stays until a commit or a rollback.
#[derive(Debug, Clone)]
pub(crate) struct DirtyEntry {
    /// Value of the entry in the DB, which is the prior state until the next commit.
    /// `None` when the DB holds no value for the key (e.g. an entry added since the last commit).
    pub(crate) clean_snapshot: Option<Arc<StateEntryType>>,
    /// Change since the last commit, which holds the posterior value.
    pub(crate) change: StateEntryChange,
}

/// Result of reading the prior or the posterior value of a key from `StateCache`.
/// `StateManager` reads the DB only for `NotCached`.
#[derive(Debug, Clone)]
pub(crate) enum StateCacheRead {
    /// The cache holds no entry for the key.
    NotCached,
    /// The cache holds a dirty entry that has no value on the side that was read (e.g. the posterior value of a removed entry, or the prior value of an added one).
    Absent,
    /// The cache holds the value on the side that was read.
    Present(Arc<StateEntryType>),
}

/// State entries cached by `StateManager`, shared by the STFs of a block.
///
/// Clean entries hold values in the DB and are evicted by the cache policy.
/// Dirty entries hold changes since the last commit and stay until a commit or a rollback.
pub struct StateCache {
    /// Values in the DB, bounded by the max capacity.
    clean_entries: Cache<StateKey, Arc<StateEntryType>>,
    /// Dirty entries, kept apart from `clean_entries` because its admission policy may evict any entry.
    dirty_entries: Mutex<HashMap<StateKey, DirtyEntry>>,
}

impl StateCache {
    /// Creates a `StateCache` that holds at most `max_capacity` clean entries.
    pub fn new(max_capacity: usize) -> Self {
        Self {
            clean_entries: Cache::new(max_capacity as u64),
            dirty_entries: Mutex::new(HashMap::new()),
        }
    }

    fn dirty_entries_guard(&self) -> MutexGuard<'_, HashMap<StateKey, DirtyEntry>> {
        self.dirty_entries.lock().unwrap_or_else(|poisoned| {
            tracing::error!("State cache dirty_entries lock poisoned; continuing with inner data");
            poisoned.into_inner()
        })
    }

    /// Gets the posterior value of the key, from its dirty entry if any, or else from its clean entry.
    pub(crate) fn get_posterior_value(&self, key: &StateKey) -> StateCacheRead {
        if let Some(dirty_entry) = self.dirty_entries_guard().get(key) {
            return match dirty_entry.change.posterior_value() {
                Some(value) => StateCacheRead::Present(value.clone()),
                None => StateCacheRead::Absent,
            };
        }
        self.get_clean_value(key)
    }

    /// Gets the prior value of the key, which is its value in the DB.
    /// Reads the `clean_snapshot` of its dirty entry if any, or else its clean entry.
    pub(crate) fn get_prior_value(&self, key: &StateKey) -> StateCacheRead {
        if let Some(dirty_entry) = self.dirty_entries_guard().get(key) {
            return match &dirty_entry.clean_snapshot {
                Some(clean_snapshot) => StateCacheRead::Present(clean_snapshot.clone()),
                None => StateCacheRead::Absent,
            };
        }
        self.get_clean_value(key)
    }

    /// Gets the value of the clean entry of the key, which counts as a read for the eviction policy.
    fn get_clean_value(&self, key: &StateKey) -> StateCacheRead {
        match self.clean_entries.get(key) {
            Some(value_in_db) => StateCacheRead::Present(value_in_db),
            None => StateCacheRead::NotCached,
        }
    }

    /// Inserts a value read from the DB as a clean entry unless the key holds a dirty entry.
    ///
    /// Parallel STFs may read a key that another STF writes (e.g. the disputes STF reads the prior `κ` while the active set STF writes `κ'`).
    /// Reads look up dirty entries first, so the clean entry never hides a dirty one.
    /// The check keeps a value that is not in the DB out of the clean entries (e.g. a decoded test-only `Raw` entry added since the last commit).
    pub(crate) fn insert_clean_entry_unless_dirty(
        &self,
        key: StateKey,
        value_in_db: StateEntryType,
    ) {
        let dirty_entries = self.dirty_entries_guard();
        if !dirty_entries.contains_key(&key) {
            self.clean_entries.insert(key, Arc::new(value_in_db));
        }
    }

    /// Inserts a dirty entry, replacing the dirty entry of the key if any.
    pub(crate) fn insert_dirty_entry(&self, key: StateKey, dirty_entry: DirtyEntry) {
        self.dirty_entries_guard().insert(key, dirty_entry);
    }

    /// Stores `value` as the dirty `Add` entry of a key that has no posterior value.
    /// Keeps the `clean_snapshot` of an entry removed since the last commit. Without a dirty entry the DB holds no value for the key, so the `clean_snapshot` is `None`.
    pub(crate) fn add_entry(&self, key: StateKey, value: StateEntryType) {
        let mut dirty_entries = self.dirty_entries_guard();
        let clean_snapshot = dirty_entries
            .get(&key)
            .and_then(|dirty_entry| dirty_entry.clean_snapshot.clone());
        dirty_entries.insert(
            key,
            DirtyEntry {
                clean_snapshot,
                change: StateEntryChange::Add(Arc::new(value)),
            },
        );
    }

    // Note: test-only
    /// Drops all clean entries. Dirty entries stay until a commit or a rollback.
    pub(crate) fn invalidate_all(&self) {
        self.clean_entries.invalidate_all();
    }

    /// Applies a state mutation to the posterior value of the key and stores the result as its dirty entry.
    /// `value_in_db` is the value in the DB, which the mutation starts from when the key has no dirty entry.
    /// Fails with `StateKeyNotInitialized` when the entry was removed since the last commit.
    pub(crate) fn with_mut_entry<T, F, E>(
        &self,
        state_key: &StateKey,
        value_in_db: T,
        state_mut: StateMut,
        f: F,
    ) -> Result<(), StateManagerError>
    where
        T: StateComponent,
        F: FnOnce(&mut T) -> Result<(), E>,
        StateManagerError: From<E>,
    {
        // The closure runs outside the lock, on a copy of the dirty entry
        let dirty_entry = self.dirty_entries_guard().get(state_key).cloned();
        let (clean_snapshot, mut value, is_added) = match dirty_entry {
            Some(DirtyEntry {
                clean_snapshot,
                change: StateEntryChange::Add(value),
            }) => (clean_snapshot, value, true),
            Some(DirtyEntry {
                clean_snapshot,
                change: StateEntryChange::Update(value),
            }) => (clean_snapshot, value, false),
            Some(DirtyEntry {
                change: StateEntryChange::Remove,
                ..
            }) => {
                return Err(StateManagerError::StateKeyNotInitialized(
                    state_key.encode_hex(),
                ));
            }
            None => {
                let value = Arc::new(value_in_db.into_entry_type());
                (Some(value.clone()), value, false)
            }
        };

        let value_mut = T::from_entry_type_mut(Arc::make_mut(&mut value))
            .ok_or(StateManagerError::UnexpectedEntryType)?;
        f(value_mut)?; // Call the closure to apply the state mutation

        let change = match state_mut {
            StateMut::Remove => StateEntryChange::Remove,
            StateMut::Update if !is_added => StateEntryChange::Update(value),
            // An added entry stays `Add` when it is updated, so that the commit adds it to the DB
            StateMut::Add | StateMut::Update => StateEntryChange::Add(value),
        };
        self.dirty_entries_guard().insert(
            state_key.clone(),
            DirtyEntry {
                clean_snapshot,
                change,
            },
        );
        Ok(())
    }

    /// Collects the change of every dirty entry, which is the input of a commit.
    pub(crate) fn collect_state_entry_changes(&self) -> Vec<(StateKey, StateEntryChange)> {
        self.dirty_entries_guard()
            .iter()
            .map(|(key, dirty_entry)| (key.clone(), dirty_entry.change.clone()))
            .collect()
    }

    /// Syncs the cache with the DB after a commit of the dirty entries, and clears them.
    pub(crate) fn apply_direct_commit(
        &self,
        committed_state_entry_changes: &[(StateKey, StateEntryChange)],
    ) {
        self.apply_deferred_commit(committed_state_entry_changes);
        self.dirty_entries_guard().clear();
    }

    /// Syncs the cache with the DB after a commit of a staged block, whose dirty entries were rolled back when it was staged.
    /// Added and updated values become clean entries, and removed keys leave the cache.
    pub(crate) fn apply_deferred_commit(
        &self,
        committed_state_entry_changes: &[(StateKey, StateEntryChange)],
    ) {
        for (key, change) in committed_state_entry_changes {
            match change.posterior_value() {
                Some(value) => self.clean_entries.insert(key.clone(), value.clone()),
                None => self.clean_entries.invalidate(key),
            }
        }
        self.clean_entries.sync();
    }

    /// Rolls back all dirty entries to their values in the DB.
    /// Keys that the DB holds no value for (e.g. entries added since the last commit) leave the cache.
    pub(crate) fn rollback_dirty_cache(&self) {
        let dirty_entries = std::mem::take(&mut *self.dirty_entries_guard());
        for (key, dirty_entry) in dirty_entries {
            match dirty_entry.clean_snapshot {
                Some(clean_snapshot) => self.clean_entries.insert(key, clean_snapshot),
                None => self.clean_entries.invalidate(&key),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Timeslot;
    use fr_common::{Octets, STATE_KEY_SIZE};
    use mini_moka::sync::ConcurrentCacheExt;
    use std::error::Error;

    fn raw_entry(octet: u8) -> StateEntryType {
        StateEntryType::Raw(Octets::from_vec(vec![octet]))
    }

    /// Returns the octets of a `Raw` value that the cache holds, or `None` for any other read.
    fn raw_octets(state_cache_read: StateCacheRead) -> Option<Vec<u8>> {
        match state_cache_read {
            StateCacheRead::Present(value) => match value.as_ref() {
                StateEntryType::Raw(octets) => Some(octets.as_slice().to_vec()),
                _ => None,
            },
            StateCacheRead::NotCached | StateCacheRead::Absent => None,
        }
    }

    /// Returns a `Timeslot` value that the cache holds, or `None` for any other read.
    fn timeslot(state_cache_read: StateCacheRead) -> Option<Timeslot> {
        match state_cache_read {
            StateCacheRead::Present(value) => match value.as_ref() {
                StateEntryType::Timeslot(timeslot) => Some(*timeslot),
                _ => None,
            },
            StateCacheRead::NotCached | StateCacheRead::Absent => None,
        }
    }

    #[test]
    fn test_state_cache_eviction() {
        let capacity = 3;
        let cache = StateCache::new(capacity);
        assert_eq!(cache.clean_entries.entry_count(), 0);
        // Add keys: [0, 0, ...], [1, 0, ...], [2, 0, ...]
        for i in 0..capacity {
            let mut key_arr = [0u8; STATE_KEY_SIZE];
            key_arr[0] = i as u8;
            let data = Octets::from_vec(vec![i as u8; 3]);
            cache
                .insert_clean_entry_unless_dirty(StateKey::new(key_arr), StateEntryType::Raw(data));
        }
        cache.clean_entries.sync();
        assert_eq!(cache.clean_entries.entry_count() as usize, capacity);

        // New key: [3, 0, ...]
        let mut key_arr = [0u8; STATE_KEY_SIZE];
        key_arr[0] = capacity as u8;
        let data = Octets::from_vec(vec![capacity as u8; 3]);
        cache.insert_clean_entry_unless_dirty(StateKey::new(key_arr), StateEntryType::Raw(data));
        cache.clean_entries.sync();
        assert!(
            cache.clean_entries.entry_count() as usize <= capacity,
            "Cache eviction must work and total entries should not exceed the max capacity"
        );
    }

    #[test]
    fn test_clean_entry_from_db_keeps_dirty_entry() -> Result<(), Box<dyn Error>> {
        let cache = StateCache::new(16);
        let key = StateKey::new([8u8; STATE_KEY_SIZE]);

        // A write marks the entry dirty while a parallel read is loading the prior value from the DB
        cache.insert_dirty_entry(
            key.clone(),
            DirtyEntry {
                clean_snapshot: Some(Arc::new(raw_entry(0))),
                change: StateEntryChange::Update(Arc::new(raw_entry(1))),
            },
        );
        cache.insert_clean_entry_unless_dirty(key.clone(), raw_entry(0));

        assert!(!cache.clean_entries.contains_key(&key));
        assert_eq!(raw_octets(cache.get_posterior_value(&key)), Some(vec![1]));
        assert!(matches!(
            cache.collect_state_entry_changes().as_slice(),
            [(_, StateEntryChange::Update(_))]
        ));
        Ok(())
    }

    #[test]
    fn test_rollback_reverts_entry_in_db_and_evicts_entry_absent_from_db(
    ) -> Result<(), Box<dyn Error>> {
        let cache = StateCache::new(16);
        // A committed entry removed and then added again since the last commit
        let readded_key = StateKey::new([1u8; STATE_KEY_SIZE]);
        cache.insert_dirty_entry(
            readded_key.clone(),
            DirtyEntry {
                clean_snapshot: Some(Arc::new(raw_entry(1))),
                change: StateEntryChange::Add(Arc::new(raw_entry(2))),
            },
        );
        // An entry added and then removed since the last commit
        let removed_key = StateKey::new([2u8; STATE_KEY_SIZE]);
        cache.insert_dirty_entry(
            removed_key.clone(),
            DirtyEntry {
                clean_snapshot: None,
                change: StateEntryChange::Remove,
            },
        );

        cache.rollback_dirty_cache();

        assert_eq!(
            raw_octets(cache.get_posterior_value(&readded_key)),
            Some(vec![1])
        );
        // `NotCached` rather than `Absent` shows that the dirty entry is gone too
        assert!(matches!(
            cache.get_posterior_value(&removed_key),
            StateCacheRead::NotCached
        ));
        assert!(cache.collect_state_entry_changes().is_empty());
        Ok(())
    }

    #[test]
    fn test_dirty_entry_outlives_eviction_of_clean_entries() -> Result<(), Box<dyn Error>> {
        let capacity = 256;
        let cache = StateCache::new(capacity);
        let state_key = |index: u32| {
            let mut key_arr = [0u8; STATE_KEY_SIZE];
            key_arr[..4].copy_from_slice(&index.to_be_bytes());
            StateKey::new(key_arr)
        };
        // Clean entries read from the DB fill the cache
        for index in 0..capacity as u32 {
            cache.get_posterior_value(&state_key(index));
            cache.insert_clean_entry_unless_dirty(state_key(index), raw_entry(0));
        }
        cache.clean_entries.sync();
        let dirty_key = state_key(u32::MAX);
        cache.insert_dirty_entry(
            dirty_key.clone(),
            DirtyEntry {
                clean_snapshot: None,
                change: StateEntryChange::Add(Arc::new(raw_entry(1))),
            },
        );
        // Clean entries read more often than the ones before them take their place
        for index in capacity as u32..4 * capacity as u32 {
            for _ in 0..3 {
                cache.get_posterior_value(&state_key(index));
            }
            cache.insert_clean_entry_unless_dirty(state_key(index), raw_entry(0));
            cache.clean_entries.sync();
        }

        assert_eq!(
            raw_octets(cache.get_posterior_value(&dirty_key)),
            Some(vec![1])
        );
        assert!(cache
            .collect_state_entry_changes()
            .iter()
            .any(|(state_key, change)| state_key == &dirty_key
                && matches!(change, StateEntryChange::Add(_))));
        Ok(())
    }

    #[test]
    fn test_with_mut_entry_starts_from_value_in_db_of_uncached_key() -> Result<(), Box<dyn Error>> {
        let cache = StateCache::new(16);
        let key = StateKey::new([3u8; STATE_KEY_SIZE]);
        // The clean entry read from the DB may be evicted before the mutation, so none is cached
        cache.with_mut_entry(&key, Timeslot::new(1), StateMut::Update, |timeslot| {
            *timeslot = Timeslot::new(2);
            Ok::<(), StateManagerError>(())
        })?;

        assert_eq!(
            timeslot(cache.get_posterior_value(&key)),
            Some(Timeslot::new(2))
        );
        assert_eq!(
            timeslot(cache.get_prior_value(&key)),
            Some(Timeslot::new(1))
        );
        assert!(matches!(
            cache.collect_state_entry_changes().as_slice(),
            [(_, StateEntryChange::Update(_))]
        ));
        Ok(())
    }

    #[test]
    fn test_with_mut_entry_rejects_entry_removed_since_last_commit() -> Result<(), Box<dyn Error>> {
        let cache = StateCache::new(16);
        let key = StateKey::new([6u8; STATE_KEY_SIZE]);
        cache.insert_dirty_entry(
            key.clone(),
            DirtyEntry {
                clean_snapshot: Some(Arc::new(StateEntryType::Timeslot(Timeslot::new(1)))),
                change: StateEntryChange::Remove,
            },
        );

        let mut is_closure_called = false;
        let result = cache.with_mut_entry(&key, Timeslot::new(1), StateMut::Update, |_| {
            is_closure_called = true;
            Ok::<(), StateManagerError>(())
        });

        assert!(matches!(
            result,
            Err(StateManagerError::StateKeyNotInitialized(_))
        ));
        assert!(!is_closure_called);
        assert!(matches!(
            cache.get_posterior_value(&key),
            StateCacheRead::Absent
        ));
        Ok(())
    }

    #[test]
    fn test_with_mut_entry_keeps_added_entry_as_add_on_update() -> Result<(), Box<dyn Error>> {
        let cache = StateCache::new(16);
        let key = StateKey::new([7u8; STATE_KEY_SIZE]);
        cache.add_entry(key.clone(), StateEntryType::Timeslot(Timeslot::new(1)));

        // The key holds a dirty entry, so the mutation starts from its posterior value, not from `value_in_db`
        cache.with_mut_entry(&key, Timeslot::new(9), StateMut::Update, |timeslot| {
            *timeslot = Timeslot::new(2);
            Ok::<(), StateManagerError>(())
        })?;

        assert_eq!(
            timeslot(cache.get_posterior_value(&key)),
            Some(Timeslot::new(2))
        );
        assert!(matches!(
            cache.collect_state_entry_changes().as_slice(),
            [(_, StateEntryChange::Add(_))]
        ));
        assert!(matches!(
            cache.get_prior_value(&key),
            StateCacheRead::Absent
        ));
        Ok(())
    }

    #[test]
    fn test_direct_commit_replaces_clean_entries_of_dirty_keys() -> Result<(), Box<dyn Error>> {
        let cache = StateCache::new(16);
        let updated_key = StateKey::new([4u8; STATE_KEY_SIZE]);
        let removed_key = StateKey::new([5u8; STATE_KEY_SIZE]);
        // Both keys hold a clean entry read from the DB and a dirty entry
        for (key, change) in [
            (
                &updated_key,
                StateEntryChange::Update(Arc::new(raw_entry(2))),
            ),
            (&removed_key, StateEntryChange::Remove),
        ] {
            cache.insert_clean_entry_unless_dirty(key.clone(), raw_entry(1));
            cache.insert_dirty_entry(
                key.clone(),
                DirtyEntry {
                    clean_snapshot: Some(Arc::new(raw_entry(1))),
                    change,
                },
            );
        }

        cache.apply_direct_commit(&cache.collect_state_entry_changes());

        assert_eq!(
            raw_octets(cache.get_posterior_value(&updated_key)),
            Some(vec![2])
        );
        assert!(matches!(
            cache.get_posterior_value(&removed_key),
            StateCacheRead::NotCached
        ));
        assert!(cache.collect_state_entry_changes().is_empty());
        Ok(())
    }
}

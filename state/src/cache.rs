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
#[derive(Debug, Clone, PartialEq)]
pub enum StateMut {
    Add,
    Update,
    Remove,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum CacheEntryStatus {
    Clean,
    Dirty(StateMut),
}

#[derive(Debug, Clone)]
pub struct CacheEntry {
    /// Value of the entry in the DB, which is the prior state until the next commit.
    /// `None` when the DB holds no value for the key (e.g. an entry added since the last commit).
    pub(crate) clean_snapshot: Option<Arc<StateEntryType>>,
    /// Latest state cache entry value.
    pub(crate) value: Arc<StateEntryType>,
    /// State cache status (Clean or Dirty).
    pub(crate) status: CacheEntryStatus,
}

impl CacheEntry {
    pub fn new(value: StateEntryType) -> Self {
        let value = Arc::new(value);
        Self {
            clean_snapshot: Some(value.clone()),
            value,
            status: CacheEntryStatus::Clean,
        }
    }

    pub(crate) fn is_dirty(&self) -> bool {
        matches!(self.status, CacheEntryStatus::Dirty(_))
    }

    fn mark_dirty(&mut self, state_mut: StateMut) {
        self.status = CacheEntryStatus::Dirty(state_mut);
    }

    /// Reverts the entry to its value in the DB, or returns `None` when the DB holds no value for it.
    fn into_clean(mut self) -> Option<Self> {
        self.value = self.clean_snapshot.clone()?;
        self.status = CacheEntryStatus::Clean;
        Some(self)
    }

    pub fn mark_clean_and_snapshot(&mut self) {
        self.status = CacheEntryStatus::Clean;
        self.clean_snapshot = Some(self.value.clone()); // snapshot clean value
    }
}

/// State entries cached by `StateManager`, shared by the STFs of a block.
///
/// Clean entries hold values in the DB and are evicted by the cache policy.
/// Dirty entries hold changes since the last commit and stay until a commit or a rollback.
pub struct StateCache {
    /// Clean entries, bounded by the max capacity.
    inner: Cache<StateKey, CacheEntry>,
    /// Dirty entries, kept apart from `inner` because its admission policy may evict any entry.
    dirty_entries: Mutex<HashMap<StateKey, CacheEntry>>,
}

impl StateCache {
    /// Creates a `StateCache` that holds at most `max_capacity` clean entries.
    pub fn new(max_capacity: usize) -> Self {
        Self {
            inner: Cache::new(max_capacity as u64),
            dirty_entries: Mutex::new(HashMap::new()),
        }
    }

    fn dirty_entries_guard(&self) -> MutexGuard<'_, HashMap<StateKey, CacheEntry>> {
        self.dirty_entries.lock().unwrap_or_else(|poisoned| {
            tracing::error!("State cache dirty_entries lock poisoned; continuing with inner data");
            poisoned.into_inner()
        })
    }

    /// Gets the dirty entry of the key if any, or else its clean entry.
    pub(crate) fn get_entry(&self, key: &StateKey) -> Option<CacheEntry> {
        if let Some(dirty_entry) = self.dirty_entries_guard().get(key) {
            return Some(dirty_entry.clone());
        }
        self.inner.get(key)
    }

    /// Inserts an entry into the dirty entries if it is dirty, or else into the clean entries.
    pub(crate) fn insert_entry(&self, key: StateKey, entry: CacheEntry) {
        if entry.is_dirty() {
            self.dirty_entries_guard().insert(key, entry);
        } else {
            self.inner.insert(key, entry);
        }
    }

    /// Inserts a clean entry read from the DB unless the key holds a dirty entry.
    ///
    /// Parallel STFs may read a key that another STF writes (e.g. the disputes STF reads the prior `κ` while the active set STF writes `κ'`).
    /// Reads look up dirty entries first, so the clean entry never hides a dirty one.
    /// The check keeps a value that is not in the DB out of the clean entries (e.g. a decoded test-only `Raw` entry added since the last commit).
    pub(crate) fn insert_clean_entry_unless_dirty(&self, key: StateKey, entry: CacheEntry) {
        let dirty_entries = self.dirty_entries_guard();
        if !dirty_entries.contains_key(&key) {
            self.inner.insert(key, entry);
        }
    }

    // Note: test-only
    /// Drops all clean entries. Dirty entries stay until a commit or a rollback.
    pub(crate) fn invalidate_all(&self) {
        self.inner.invalidate_all();
    }

    /// Applies a state mutation to the entry of the key and marks it dirty.
    /// `clean_value` is the value in the DB, which the mutation starts from when the key has no dirty entry.
    pub(crate) fn with_mut_entry<T, F, E>(
        &self,
        state_key: &StateKey,
        clean_value: T,
        state_mut: StateMut,
        f: F,
    ) -> Result<(), StateManagerError>
    where
        T: StateComponent,
        F: FnOnce(&mut T) -> Result<(), E>,
        StateManagerError: From<E>,
    {
        let dirty_entry = self.dirty_entries_guard().get(state_key).cloned();
        let mut cache_entry =
            dirty_entry.unwrap_or_else(|| CacheEntry::new(clean_value.into_entry_type()));

        let entry_mut = T::from_entry_type_mut(Arc::make_mut(&mut cache_entry.value))
            .ok_or(StateManagerError::UnexpectedEntryType)?;

        f(entry_mut)?; // Call the closure to apply the state mutation

        // If cache entry is dirty with `StateMut::Add` and the new `state_mut` is `StateMut::Update`,
        // keep the entry marked with `StateMut::Add`. This allows mutating new entries before
        // they get committed to the db.
        if cache_entry.status != CacheEntryStatus::Dirty(StateMut::Add)
            || state_mut != StateMut::Update
        {
            cache_entry.mark_dirty(state_mut)
        }

        self.dirty_entries_guard()
            .insert(state_key.clone(), cache_entry);
        Ok(())
    }

    pub(crate) fn collect_dirty(&self) -> Vec<(StateKey, CacheEntry)> {
        self.dirty_entries_guard()
            .iter()
            .map(|(key, entry)| (key.clone(), entry.clone()))
            .collect()
    }

    /// Syncs the cache with the DB after a commit of the dirty entries, and clears them.
    pub(crate) fn apply_direct_commit(&self, dirty_entries_from_cache: &[(StateKey, CacheEntry)]) {
        self.apply_deferred_commit(dirty_entries_from_cache);
        self.dirty_entries_guard().clear();
    }

    /// Syncs the cache with the DB after a commit of a staged block, whose dirty entries were rolled back when it was staged.
    /// Added and updated entries become clean entries, and removed keys leave the cache.
    pub(crate) fn apply_deferred_commit(&self, committed_entries: &[(StateKey, CacheEntry)]) {
        for (key, entry) in committed_entries.iter() {
            match entry.status {
                CacheEntryStatus::Dirty(StateMut::Remove) => {
                    self.inner.invalidate(key);
                }
                CacheEntryStatus::Dirty(StateMut::Add)
                | CacheEntryStatus::Dirty(StateMut::Update) => {
                    let mut clean_entry = entry.clone();
                    clean_entry.mark_clean_and_snapshot();
                    self.inner.insert(key.clone(), clean_entry);
                }
                CacheEntryStatus::Clean => {
                    // This should not happen, but keep the cache entry as-is
                    self.inner.insert(key.clone(), entry.clone());
                }
            }
        }
        self.inner.sync();
    }

    /// Rolls back all dirty cache entries to their values in the DB.
    /// Entries that the DB holds no value for (e.g. entries added since the last commit) are evicted from the state cache.
    pub(crate) fn rollback_dirty_cache(&self) {
        let dirty_entries = std::mem::take(&mut *self.dirty_entries_guard());
        for (key, entry) in dirty_entries {
            match entry.into_clean() {
                Some(clean_entry) => self.inner.insert(key, clean_entry),
                None => self.inner.invalidate(&key),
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

    #[test]
    fn test_state_cache_eviction() {
        let capacity = 3;
        let cache = StateCache::new(capacity);
        assert_eq!(cache.inner.entry_count(), 0);
        // Add keys: [0, 0, ...], [1, 0, ...], [2, 0, ...]
        for i in 0..capacity {
            let mut key_arr = [0u8; STATE_KEY_SIZE];
            key_arr[0] = i as u8;
            let data = Octets::from_vec(vec![i as u8; 3]);
            cache.insert_entry(
                StateKey::new(key_arr),
                CacheEntry::new(StateEntryType::Raw(data)),
            );
        }
        cache.inner.sync();
        assert_eq!(cache.inner.entry_count() as usize, capacity);

        // New key: [3, 0, ...]
        let mut key_arr = [0u8; STATE_KEY_SIZE];
        key_arr[0] = capacity as u8;
        let data = Octets::from_vec(vec![capacity as u8; 3]);
        cache.insert_entry(
            StateKey::new(key_arr),
            CacheEntry::new(StateEntryType::Raw(data)),
        );
        cache.inner.sync();
        assert!(
            cache.inner.entry_count() as usize <= capacity,
            "Cache eviction must work and total entries should not exceed the max capacity"
        );
    }

    #[test]
    fn test_clean_entry_from_db_keeps_dirty_entry() -> Result<(), Box<dyn Error>> {
        let cache = StateCache::new(16);
        let key = StateKey::new([8u8; STATE_KEY_SIZE]);
        let prior_octets = Octets::from_vec(vec![0]);
        let posterior_octets = Octets::from_vec(vec![1]);

        // A write marks the entry dirty while a parallel read is loading the prior value from the DB
        cache.insert_entry(
            key.clone(),
            CacheEntry {
                clean_snapshot: Some(Arc::new(StateEntryType::Raw(prior_octets.clone()))),
                value: Arc::new(StateEntryType::Raw(posterior_octets.clone())),
                status: CacheEntryStatus::Dirty(StateMut::Update),
            },
        );
        cache.insert_clean_entry_unless_dirty(
            key.clone(),
            CacheEntry::new(StateEntryType::Raw(prior_octets)),
        );

        let entry = cache.get_entry(&key).ok_or("cache entry must exist")?;
        assert_eq!(entry.status, CacheEntryStatus::Dirty(StateMut::Update));
        assert!(
            matches!(entry.value.as_ref(), StateEntryType::Raw(octets) if octets == &posterior_octets)
        );
        Ok(())
    }

    #[test]
    fn test_rollback_reverts_entry_in_db_and_evicts_entry_absent_from_db(
    ) -> Result<(), Box<dyn Error>> {
        let cache = StateCache::new(16);
        let raw_entry = |octet: u8| Arc::new(StateEntryType::Raw(Octets::from_vec(vec![octet])));
        // A committed entry removed and then added again since the last commit
        let readded_key = StateKey::new([1u8; STATE_KEY_SIZE]);
        cache.insert_entry(
            readded_key.clone(),
            CacheEntry {
                clean_snapshot: Some(raw_entry(1)),
                value: raw_entry(2),
                status: CacheEntryStatus::Dirty(StateMut::Add),
            },
        );
        // An entry added and then removed since the last commit
        let removed_key = StateKey::new([2u8; STATE_KEY_SIZE]);
        cache.insert_entry(
            removed_key.clone(),
            CacheEntry {
                clean_snapshot: None,
                value: raw_entry(3),
                status: CacheEntryStatus::Dirty(StateMut::Remove),
            },
        );

        cache.rollback_dirty_cache();

        let readded_entry = cache
            .get_entry(&readded_key)
            .ok_or("cache entry must exist")?;
        assert_eq!(readded_entry.status, CacheEntryStatus::Clean);
        assert!(
            matches!(readded_entry.value.as_ref(), StateEntryType::Raw(octets) if octets.as_slice() == [1])
        );
        assert!(cache.get_entry(&removed_key).is_none());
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
        let raw_entry = |octet: u8| StateEntryType::Raw(Octets::from_vec(vec![octet]));
        // Clean entries read from the DB fill the cache
        for index in 0..capacity as u32 {
            cache.get_entry(&state_key(index));
            cache.insert_clean_entry_unless_dirty(state_key(index), CacheEntry::new(raw_entry(0)));
        }
        cache.inner.sync();
        let dirty_key = state_key(u32::MAX);
        cache.insert_entry(
            dirty_key.clone(),
            CacheEntry {
                clean_snapshot: None,
                value: Arc::new(raw_entry(1)),
                status: CacheEntryStatus::Dirty(StateMut::Add),
            },
        );
        // Clean entries read more often than the ones before them take their place
        for index in capacity as u32..4 * capacity as u32 {
            for _ in 0..3 {
                cache.get_entry(&state_key(index));
            }
            cache.insert_clean_entry_unless_dirty(state_key(index), CacheEntry::new(raw_entry(0)));
            cache.inner.sync();
        }

        let dirty_entry = cache.get_entry(&dirty_key).ok_or("dirty entry must stay")?;
        assert_eq!(dirty_entry.status, CacheEntryStatus::Dirty(StateMut::Add));
        assert!(cache
            .collect_dirty()
            .iter()
            .any(|(state_key, _)| state_key == &dirty_key));
        Ok(())
    }

    #[test]
    fn test_with_mut_entry_starts_from_clean_value_of_uncached_key() -> Result<(), Box<dyn Error>> {
        let cache = StateCache::new(16);
        let key = StateKey::new([3u8; STATE_KEY_SIZE]);
        // The clean entry read from the DB may be evicted before the mutation, so none is cached
        cache.with_mut_entry(&key, Timeslot::new(1), StateMut::Update, |timeslot| {
            *timeslot = Timeslot::new(2);
            Ok::<(), StateManagerError>(())
        })?;

        let entry = cache.get_entry(&key).ok_or("dirty entry must exist")?;
        assert_eq!(entry.status, CacheEntryStatus::Dirty(StateMut::Update));
        assert!(
            matches!(entry.value.as_ref(), StateEntryType::Timeslot(timeslot) if *timeslot == Timeslot::new(2))
        );
        assert!(
            matches!(entry.clean_snapshot.as_deref(), Some(StateEntryType::Timeslot(timeslot)) if *timeslot == Timeslot::new(1))
        );
        Ok(())
    }

    #[test]
    fn test_direct_commit_replaces_clean_entries_of_dirty_keys() -> Result<(), Box<dyn Error>> {
        let cache = StateCache::new(16);
        let raw_entry = |octet: u8| StateEntryType::Raw(Octets::from_vec(vec![octet]));
        let updated_key = StateKey::new([4u8; STATE_KEY_SIZE]);
        let removed_key = StateKey::new([5u8; STATE_KEY_SIZE]);
        // Both keys hold a clean entry read from the DB and a dirty entry
        for (key, status) in [
            (&updated_key, StateMut::Update),
            (&removed_key, StateMut::Remove),
        ] {
            cache.insert_entry(key.clone(), CacheEntry::new(raw_entry(1)));
            cache.insert_entry(
                key.clone(),
                CacheEntry {
                    clean_snapshot: Some(Arc::new(raw_entry(1))),
                    value: Arc::new(raw_entry(2)),
                    status: CacheEntryStatus::Dirty(status),
                },
            );
        }

        cache.apply_direct_commit(&cache.collect_dirty());

        let updated_entry = cache
            .get_entry(&updated_key)
            .ok_or("updated entry must exist")?;
        assert_eq!(updated_entry.status, CacheEntryStatus::Clean);
        assert!(
            matches!(updated_entry.value.as_ref(), StateEntryType::Raw(octets) if octets.as_slice() == [2])
        );
        assert!(cache.get_entry(&removed_key).is_none());
        assert!(cache.collect_dirty().is_empty());
        Ok(())
    }
}

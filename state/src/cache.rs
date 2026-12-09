#![allow(dead_code)]
use crate::{
    error::StateManagerError,
    state_utils::{StateComponent, StateEntryType},
};
use fr_common::{ByteEncodable, StateKey};
use mini_moka::sync::{Cache, ConcurrentCacheExt};
use std::{
    collections::HashSet,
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
    /// Cached snapshot of clean state entry, synchronized with the DB.
    /// An entry added since the last commit holds the added value instead, also after it is removed again.
    pub(crate) clean_snapshot: Arc<StateEntryType>,
    /// Latest state cache entry value.
    pub(crate) value: Arc<StateEntryType>,
    /// State cache status (Clean or Dirty).
    pub(crate) status: CacheEntryStatus,
}

impl CacheEntry {
    pub fn new(value: StateEntryType) -> Self {
        let value = Arc::new(value);
        Self {
            clean_snapshot: value.clone(),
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

    fn revert_to_clean(&mut self) {
        self.value = self.clean_snapshot.clone();
        self.status = CacheEntryStatus::Clean;
    }

    pub fn mark_clean_and_snapshot(&mut self) {
        self.status = CacheEntryStatus::Clean;
        self.clean_snapshot = self.value.clone(); // snapshot clean value
    }
}

/// A thread-safe mapping from state keys to their corresponding cache entries.
pub struct StateCache {
    /// A state cache which ensures that dirty cache entries never get evicted.
    inner: Cache<StateKey, CacheEntry>,
    /// Tracks state keys of all "dirty" cache entries.
    dirty_keys: Mutex<HashSet<StateKey>>,
}

impl StateCache {
    /// Creates a `StateCache` with the given max capacity.
    /// Cache entries with `Dirty` status never gets evicted since they have zero weight.
    pub fn new(max_capacity: usize) -> Self {
        Self {
            inner: Cache::builder()
                .weigher(|_key, entry: &CacheEntry| -> u32 { u32::from(!entry.is_dirty()) })
                .max_capacity(max_capacity as u64)
                .build(),
            dirty_keys: Mutex::new(HashSet::new()),
        }
    }

    fn dirty_keys_guard(&self) -> MutexGuard<'_, HashSet<StateKey>> {
        self.dirty_keys.lock().unwrap_or_else(|poisoned| {
            tracing::error!("State cache dirty_keys lock poisoned; continuing with inner data");
            poisoned.into_inner()
        })
    }

    fn get_dirty_state_keys(&self) -> Vec<StateKey> {
        let guard = self.dirty_keys_guard();
        guard.iter().cloned().collect()
    }

    fn insert_to_dirty_state_key_set(&self, state_key: StateKey) {
        self.dirty_keys_guard().insert(state_key);
    }

    fn remove_dirty_state_key(&self, state_key: &StateKey) {
        self.dirty_keys_guard().remove(state_key);
    }

    fn clear_dirty_state_keys(&self) {
        self.dirty_keys_guard().clear();
    }

    pub(crate) fn get_entry(&self, key: &StateKey) -> Option<CacheEntry> {
        self.inner.get(key)
    }

    pub(crate) fn get_entry_status(&self, key: &StateKey) -> Option<CacheEntryStatus> {
        self.inner.get(key).map(|entry| entry.status.clone())
    }

    pub(crate) fn insert_entry(&self, key: StateKey, entry: CacheEntry) {
        if entry.is_dirty() {
            self.insert_to_dirty_state_key_set(key.clone());
        }
        self.inner.insert(key, entry);
    }

    /// Inserts a clean entry read from the DB unless the key holds a dirty entry.
    ///
    /// Parallel STFs may read a key that another STF writes (e.g. the disputes STF reads the prior `κ` while the active set STF writes `κ'`).
    /// A read that misses the cache must not overwrite the dirty entry written while it loaded from the DB.
    /// Writers mark a key dirty before inserting its entry, so checking the dirty keys under their lock is enough.
    pub(crate) fn insert_clean_entry_unless_dirty(&self, key: StateKey, entry: CacheEntry) {
        let dirty_keys = self.dirty_keys_guard();
        if !dirty_keys.contains(&key) {
            self.inner.insert(key, entry);
        }
    }

    // Note: test-only
    pub(crate) fn invalidate_all(&self) {
        self.inner.invalidate_all();
    }

    pub(crate) fn with_mut_entry<T, F, E>(
        &self,
        state_key: &StateKey,
        state_mut: StateMut,
        f: F,
    ) -> Result<(), StateManagerError>
    where
        T: StateComponent,
        F: FnOnce(&mut T) -> Result<(), E>,
        StateManagerError: From<E>,
    {
        // Cloned data
        let mut cache_entry = self
            .inner
            .get(state_key)
            .ok_or(StateManagerError::CacheEntryNotFound)?;

        let entry_mut = T::from_entry_type_mut(Arc::make_mut(&mut cache_entry.value))
            .ok_or(StateManagerError::UnexpectedEntryType)?;

        f(entry_mut)?; // Call the closure to apply the state mutation

        // If cache entry is dirty with `StateMut::Add` and the new `state_mut` is `StateMut::Update`,
        // keep the entry marked with `StateMut::Add`. This allows mutating new entries before
        // they get committed to the db.
        if cache_entry.status != CacheEntryStatus::Dirty(StateMut::Add)
            || state_mut != StateMut::Update
        {
            self.insert_to_dirty_state_key_set(state_key.clone());
            cache_entry.mark_dirty(state_mut)
        }

        self.inner.insert(state_key.clone(), cache_entry);
        Ok(())
    }

    pub(crate) fn mark_entry_clean_and_snapshot(
        &self,
        key: &StateKey,
    ) -> Result<(), StateManagerError> {
        let mut cache_entry = self
            .inner
            .get(key)
            .ok_or(StateManagerError::CacheEntryNotFound)?;
        cache_entry.mark_clean_and_snapshot();
        self.remove_dirty_state_key(key);
        self.inner.insert(key.clone(), cache_entry);
        Ok(())
    }

    pub(crate) fn collect_dirty(&self) -> Vec<(StateKey, CacheEntry)> {
        let dirty_keys = self.get_dirty_state_keys();
        dirty_keys
            .into_iter()
            .filter_map(|key| self.get_entry(&key).map(|entry| (key, entry)))
            .collect()
    }

    /// Syncs up the state cache with the global state after direct state commitment from the
    /// dirty state cache, by removing cache entries that are deleted from the global state and
    /// marking added or updated entries as clean.
    pub(crate) fn apply_direct_commit(&self, dirty_entries_from_cache: &[(StateKey, CacheEntry)]) {
        for (key, entry) in dirty_entries_from_cache.iter() {
            // Remove cache entries that are removed from the global state
            if let CacheEntryStatus::Dirty(StateMut::Remove) = entry.status {
                self.inner.invalidate(key);
            } else if let Some(mut entry_mut) = self.inner.get(key) {
                entry_mut.mark_clean_and_snapshot();
                self.inner.insert(key.clone(), entry_mut);
            }
        }
        self.inner.sync();
        self.clear_dirty_state_keys();
    }

    /// Applies the provided dirty cache entries from a state commit artifact of staged block
    /// marking inserted and updated entries as clean snapshots and evicting removals.
    /// This is used when a staged block is finalized, after the cache had already
    /// been rolled back when the block was staged.
    pub(crate) fn apply_deferred_commit(
        &self,
        dirty_entries_from_staged_block: &[(StateKey, CacheEntry)],
    ) {
        for (key, entry) in dirty_entries_from_staged_block.iter() {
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

    /// Rolls back all dirty cache entries to the clean status.
    /// `Add`ed entries will be explicitly evicted from the state cache.
    /// `Update`d or `Remove`d entries will be reverted back to the clean snapshot.
    pub(crate) fn rollback_dirty_cache(&self) {
        let dirty_keys = self.get_dirty_state_keys();
        dirty_keys.into_iter().for_each(|key| {
            if let Some(mut entry) = self.get_entry(&key) {
                match entry.status {
                    CacheEntryStatus::Dirty(StateMut::Add) => {
                        self.inner.invalidate(&key);
                    }
                    CacheEntryStatus::Dirty(StateMut::Update)
                    | CacheEntryStatus::Dirty(StateMut::Remove) => {
                        entry.revert_to_clean();
                        self.insert_entry(key, entry);
                    }
                    CacheEntryStatus::Clean => {
                        tracing::warn!(
                            "Dirty state cache key points to clean entry. StateKey={}",
                            key.to_hex()
                        );
                    }
                }
            } else {
                tracing::warn!(
                    "Dirty state cache key missing from cache. StateKey={}",
                    key.to_hex()
                );
            }
        });
        self.clear_dirty_state_keys();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
                clean_snapshot: Arc::new(StateEntryType::Raw(prior_octets.clone())),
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
}

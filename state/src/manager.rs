use crate::{
    cache::{CacheEntry, CacheEntryStatus, StateCache, StateMut},
    error::StateManagerError,
    merkle_interface::{
        actor::{MerkleActor, MerkleCommand, MerkleManagerHandle},
        manager::{DBWriteSetWithRoot, MerkleManager},
    },
    provider::HostStateProvider,
    state_db::StateDB,
    state_utils::{
        get_account_lookups_state_key, get_account_metadata_state_key,
        get_account_preimage_state_key, get_account_storage_state_key, get_simple_state_key,
        AccountStateComponent, SimpleStateComponent, StateComponent, StateEntryType,
    },
    types::{
        privileges::PrivilegedServices, AccountLookupsEntry, AccountMetadata,
        AccountPreimagesEntry, AccountStorageEntry, AccumulateHistory, AccumulateQueue, ActiveSet,
        AuthPool, AuthQueue, BlockHistory, DisputesState, EpochEntropy, LastAccumulateOutputs,
        OnChainStatistics, PastSet, PendingReports, SafroleState, SlotSealer, StagingSet, Timeslot,
        ValidatorSet,
    },
};
use async_trait::async_trait;
use fr_codec::prelude::*;
use fr_common::{
    CodeHash, Hash32, LookupsKey, MerkleRoot, Octets, PreimagesKey, ServiceId, StateHash, StateKey,
    StorageKey, TimeslotIndex,
};
use fr_config::StorageConfig;
use fr_crypto::{
    hash,
    types::{BandersnatchRingRoot, Ed25519PubKey, ValidatorKeySet},
    vrf::bandersnatch_vrf::RingVrfVerifier,
    Blake2b256,
};
use fr_db::{
    core::{
        cached_db::{CacheItem, DBKey},
        core_db::CoreDB,
    },
    WriteBatch,
};
use fr_state_merkle_v2::{merkle_db::MerkleDB, types::LeafNodeData};
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};
use tokio::sync::mpsc;
use tracing::{debug_span, instrument};

#[derive(Clone)]
pub struct StateCommitArtifact {
    db_write_set_with_root: DBWriteSetWithRoot,
    dirty_cache_entries: Vec<(StateKey, CacheEntry)>,
}

/// Compact representation of staged state changes without mutating storage.
/// Used by fuzzing to reconstruct a staged block's posterior state.
#[derive(Clone, Debug)]
pub enum StateDelta {
    Remove,
    Write(Vec<u8>),
}

impl StateCommitArtifact {
    pub fn state_root(&self) -> &MerkleRoot {
        &self.db_write_set_with_root.new_merkle_root
    }

    /// Returns the state delta entries represented by this staged commit.
    /// This is primarily used by fuzzing utilities to reconstruct a staged state
    /// without applying the commit to storage.
    pub fn state_delta_entries(&self) -> Result<Vec<(StateKey, StateDelta)>, StateManagerError> {
        let mut state_deltas = Vec::with_capacity(self.dirty_cache_entries.len());
        for (key, entry) in &self.dirty_cache_entries {
            let delta = match entry.status {
                CacheEntryStatus::Dirty(StateMut::Remove) => StateDelta::Remove,
                CacheEntryStatus::Dirty(StateMut::Add)
                | CacheEntryStatus::Dirty(StateMut::Update)
                | CacheEntryStatus::Clean => {
                    let encoded = entry.value.as_ref().encode()?;
                    StateDelta::Write(encoded)
                }
            };
            state_deltas.push((key.clone(), delta));
        }
        Ok(state_deltas)
    }
}

#[derive(Clone)]
pub struct RingContext {
    pub inserted_at: TimeslotIndex,
    pub validator_set: ValidatorKeySet,
    pub verifier: RingVrfVerifier,
    pub ring_root: BandersnatchRingRoot,
}

#[derive(Default)]
struct RingCache {
    /// Ring context cached for Tickets Xt validation in the current epoch.
    curr: Option<RingContext>,
    /// Speculatively computed Ring VRF verifier and its context
    /// cached for the next per-epoch Safrole state transition.
    staging: Option<RingContext>,
}

impl RingCache {
    fn curr(&self) -> Option<&RingContext> {
        self.curr.as_ref()
    }

    fn staging(&self) -> Option<&RingContext> {
        self.staging.as_ref()
    }

    fn rotate(&mut self) {
        self.curr = self.staging.clone();
    }
}

/// Context of the last transitioned staging set used for identifying validity of RingVrfVerifier in ring cache.
#[derive(Clone, Debug, Default)]
pub struct LastStagingSetTransitionContext {
    /// Timeslot index for the last RingVrfVerifier update.
    pub last_staging_set_transition_slot: TimeslotIndex,
    /// Hash of the effective staging set (with offenders removed) used to derive the last RingVrfVerifier.
    pub last_effective_staging_set_hash: Hash32,
}

pub struct StateManager {
    state_db: StateDB,
    cache: StateCache,
    merkle_manager: MerkleManagerHandle,
    ring_cache: RwLock<RingCache>,
    last_staging_set_transition_context: RwLock<LastStagingSetTransitionContext>,
}

macro_rules! impl_simple_state_accessors {
    ($state_type:ty, $fn_type:ident) => {
        paste::paste! {
            pub async fn [<get_ $fn_type>](&self) -> Result<$state_type, StateManagerError> {
                self.get_simple_state_entry().await
            }

            pub async fn [<get_ $fn_type _clean>](&self) -> Result<$state_type, StateManagerError> {
                self.get_clean_simple_state_entry().await
            }

            pub async fn [<with_mut_ $fn_type>]<F, E>(
                &self,
                state_mut: StateMut,
                f: F,
            ) -> Result<(), StateManagerError>
            where
                F: FnOnce(&mut $state_type) -> Result<(), E>,
                StateManagerError: From<E>
            {
                self.with_mut_simple_state_entry(state_mut, f).await
            }

            pub async fn [<add_ $fn_type>](&self, state_entry: $state_type) -> Result<(), StateManagerError> {
                self.add_simple_state_entry(state_entry).await
            }
        }
    };
}

#[async_trait]
impl HostStateProvider for StateManager {
    async fn get_privileged_services(&self) -> Result<PrivilegedServices, StateManagerError> {
        self.get_privileged_services().await
    }

    async fn get_auth_queue(&self) -> Result<AuthQueue, StateManagerError> {
        self.get_auth_queue().await
    }

    async fn account_exists(&self, service_id: ServiceId) -> Result<bool, StateManagerError> {
        self.account_exists(service_id).await
    }

    async fn get_account_metadata(
        &self,
        service_id: ServiceId,
    ) -> Result<Option<AccountMetadata>, StateManagerError> {
        self.get_account_metadata(service_id).await
    }

    async fn get_account_storage_entry(
        &self,
        service_id: ServiceId,
        storage_key: &StorageKey,
    ) -> Result<Option<AccountStorageEntry>, StateManagerError> {
        self.get_account_storage_entry(service_id, storage_key)
            .await
    }

    async fn get_account_preimages_entry(
        &self,
        service_id: ServiceId,
        preimages_key: &PreimagesKey,
    ) -> Result<Option<AccountPreimagesEntry>, StateManagerError> {
        self.get_account_preimages_entry(service_id, preimages_key)
            .await
    }

    async fn get_account_lookups_entry(
        &self,
        service_id: ServiceId,
        lookups_key: &LookupsKey,
    ) -> Result<Option<AccountLookupsEntry>, StateManagerError> {
        self.get_account_lookups_entry(service_id, lookups_key)
            .await
    }

    async fn lookup_historical_preimage(
        &self,
        service_id: ServiceId,
        reference_timeslot: &Timeslot,
        preimage_hash: &PreimagesKey,
    ) -> Result<Option<Vec<u8>>, StateManagerError> {
        self.lookup_historical_preimage(service_id, reference_timeslot, preimage_hash)
            .await
    }
}

impl StateManager {
    pub fn from_core_db(core_db: Arc<CoreDB>, cfg: &StorageConfig) -> Self {
        Self::new(
            StateDB::new(
                core_db.clone(),
                cfg.cfs.state_db.cf_name,
                cfg.cfs.state_db.cache_size,
            ),
            MerkleDB::new(
                core_db.clone(),
                cfg.cfs.merkle_nodes_db.cf_name,
                cfg.cfs.merkle_leaf_paths_db.cf_name,
                cfg.cfs.merkle_nodes_db.cache_size,
                cfg.cfs.merkle_leaf_paths_db.cache_size,
            ),
            StateCache::new(cfg.state_cache_size),
        )
    }

    pub fn new(state_db: StateDB, merkle_db: MerkleDB, cache: StateCache) -> Self {
        // Open a mpsc channel to be used for communication between StateManager and MerkleActor.
        const CHANNEL_SIZE: usize = 10;
        let (merkle_mpsc_send, merkle_mpsc_recv) = mpsc::channel::<MerkleCommand>(CHANNEL_SIZE);
        let merkle_actor = MerkleActor::new(MerkleManager::new(merkle_db), merkle_mpsc_recv);

        tokio::spawn(merkle_actor.run());

        Self {
            state_db,
            cache,
            merkle_manager: MerkleManagerHandle {
                sender: merkle_mpsc_send,
            },
            ring_cache: RwLock::new(RingCache::default()),
            last_staging_set_transition_context: RwLock::new(
                LastStagingSetTransitionContext::default(),
            ),
        }
    }

    fn last_staging_set_transition_context_read_guard(
        &self,
    ) -> RwLockReadGuard<'_, LastStagingSetTransitionContext> {
        self.last_staging_set_transition_context
            .read().unwrap_or_else(|poisoned| {
            tracing::error!("Last staging set transition context read lock poisoned; continuing with inner data");
            poisoned.into_inner()
        })
    }

    fn last_staging_set_transition_context_write_guard(
        &self,
    ) -> RwLockWriteGuard<'_, LastStagingSetTransitionContext> {
        self.last_staging_set_transition_context
            .write().unwrap_or_else(|poisoned| {
            tracing::error!("Last staging set transition context write lock poisoned; continuing with inner data");
            poisoned.into_inner()
        })
    }

    pub fn last_staging_set_transition_context(&self) -> LastStagingSetTransitionContext {
        self.last_staging_set_transition_context_read_guard()
            .clone()
    }

    pub fn last_staging_set_transition_slot(&self) -> TimeslotIndex {
        self.last_staging_set_transition_context()
            .last_staging_set_transition_slot
    }

    pub fn update_last_staging_set_hash(&self, staging_set_hash: Hash32) {
        let mut guard = self.last_staging_set_transition_context_write_guard();
        guard.last_effective_staging_set_hash = staging_set_hash;
    }

    pub fn update_last_staging_set_transition_context(
        &self,
        slot: TimeslotIndex,
        staging_set_hash: Hash32,
    ) {
        let mut guard = self.last_staging_set_transition_context_write_guard();
        *guard = LastStagingSetTransitionContext {
            last_staging_set_transition_slot: slot,
            last_effective_staging_set_hash: staging_set_hash,
        };
    }

    fn ring_cache_read_guard(&self) -> RwLockReadGuard<'_, RingCache> {
        self.ring_cache.read().unwrap_or_else(|poisoned| {
            tracing::error!("Ring cache read lock poisoned; continuing with inner data");
            poisoned.into_inner()
        })
    }

    fn ring_cache_write_guard(&self) -> RwLockWriteGuard<'_, RingCache> {
        self.ring_cache.write().unwrap_or_else(|poisoned| {
            tracing::error!("Ring cache write lock poisoned; continuing with inner data");
            poisoned.into_inner()
        })
    }

    /// Gets cached ring context or generates one, if not found from the cache,
    /// for the TicketsXt validation for the current epoch.
    /// In general, this should be found from the cache.
    pub async fn get_or_generate_curr_ring_context(
        &self,
        curr_timeslot_index: TimeslotIndex,
        validator_set: &ValidatorKeySet,
    ) -> Result<(RingVrfVerifier, BandersnatchRingRoot), StateManagerError> {
        // Check the cache
        if let Some(RingContext {
            inserted_at,
            validator_set,
            verifier,
            ring_root,
        }) = self.ring_cache_read_guard().curr()
        {
            // Validate if the `curr` ring cache holds the correct latest ring context
            let LastStagingSetTransitionContext {
                last_staging_set_transition_slot,
                last_effective_staging_set_hash,
            } = self.last_staging_set_transition_context();

            if last_staging_set_transition_slot < *inserted_at {
                return Ok((verifier.clone(), ring_root.clone()));
            }

            // Extra check for the same-slot fork making the ring cache stale
            if last_staging_set_transition_slot == *inserted_at {
                let expected_effective_staging_set_hash =
                    hash::<Blake2b256>(&StagingSet(validator_set.clone()).encode()?)?;
                if last_effective_staging_set_hash == expected_effective_staging_set_hash {
                    return Ok((verifier.clone(), ring_root.clone()));
                }
            }
        }

        // Generate `RingVrfVerifier` with the current pending set after per-epoch Safrole STF (γP′)
        // and cache it to the `StateManager`.
        let verifier = RingVrfVerifier::new(validator_set)?;
        let ring_root = verifier.compute_ring_root()?;
        let ring_context = RingContext {
            inserted_at: curr_timeslot_index,
            validator_set: validator_set.clone(),
            verifier: verifier.clone(),
            ring_root: ring_root.clone(),
        };

        let mut guard = self.ring_cache_write_guard();
        guard.curr = Some(ring_context);
        Ok((verifier, ring_root))
    }

    /// Gets cached ring context or generates one, if not found from the cache,
    /// for the next per-epoch Safrole transition.
    pub async fn get_or_generate_staging_ring_context(
        &self,
        curr_timeslot_index: TimeslotIndex,
        validator_set: &ValidatorKeySet,
    ) -> Result<(RingVrfVerifier, BandersnatchRingRoot), StateManagerError> {
        // Check the cache
        if let Some(RingContext {
            inserted_at,
            validator_set,
            verifier,
            ring_root,
        }) = self.ring_cache_read_guard().staging()
        {
            let expected_effective_staging_set_hash =
                hash::<Blake2b256>(&StagingSet(validator_set.clone()).encode()?)?;

            // The cache entry is valid only if StagingSet was not mutated after its insertion
            // Check both the transition slot and the effective staging set hash
            let LastStagingSetTransitionContext {
                last_staging_set_transition_slot,
                last_effective_staging_set_hash,
            } = self.last_staging_set_transition_context();

            if last_staging_set_transition_slot <= *inserted_at
                && last_effective_staging_set_hash == expected_effective_staging_set_hash
            {
                return Ok((verifier.clone(), ring_root.clone()));
            }
        }

        // Generate `RingVrfVerifier` with the current pending set after per-epoch Safrole STF (γP′)
        // and cache it to the `StateManager`.
        let verifier = {
            let span = debug_span!("new_ring_verifier");
            let _e = span.enter();
            RingVrfVerifier::new(validator_set)?
        };
        let ring_root = verifier.compute_ring_root()?;
        self.update_staging_ring_cache_entry(RingContext {
            inserted_at: curr_timeslot_index,
            validator_set: validator_set.clone(),
            verifier: verifier.clone(),
            ring_root: ring_root.clone(),
        });
        Ok((verifier, ring_root))
    }

    /// Updates the `staging` ring cache entry.
    ///
    /// This is triggered by StagingSet transition, speculatively computing RingVRFVerifier
    /// that could be used for the next per-epoch Safrole state transition.
    pub fn update_staging_ring_cache_entry(&self, ring_cache_entry: RingContext) {
        let mut guard = self.ring_cache_write_guard();
        if let Some(entry) = guard.staging() {
            if entry.inserted_at >= ring_cache_entry.inserted_at {
                // Do not update if the incoming cache entry is outdated
                return;
            }
        }
        guard.staging = Some(ring_cache_entry);
    }

    /// Updates the `staging` ring cache entry only when it matches the latest staging-set state.
    pub fn update_staging_ring_cache_entry_guarded(
        &self,
        ring_cache_entry: RingContext,
        expected_effective_staging_set_hash: Hash32,
    ) {
        let LastStagingSetTransitionContext {
            last_staging_set_transition_slot,
            last_effective_staging_set_hash,
        } = self.last_staging_set_transition_context();

        if last_staging_set_transition_slot != ring_cache_entry.inserted_at {
            return;
        }
        if last_effective_staging_set_hash != expected_effective_staging_set_hash {
            return;
        }

        self.update_staging_ring_cache_entry(ring_cache_entry);
    }

    /// Commits and rotates the ring cache, advancing `staging` to `curr`.
    ///
    /// This is invoked at the very beginning of epoch-changing STFs, so that if StagingSet gets
    /// updated in the same block, it can be cached into the right place (`staging`).
    ///
    /// Note: `staging` ring cache entry might be stale if the `schedule_ring_cache_update` task
    /// fired in the previous epoch has not been completed yet. In that case, the consumer of the
    /// ring cache is responsible for checking the freshness of the ring cache entry by comparing
    /// `StateManager.last_staging_set_transition_slot` and `RingContext.inserted_at`.
    pub fn commit_and_rotate_ring_cache(&self) {
        let mut guard = self.ring_cache_write_guard();
        guard.rotate();
    }

    /// Invalidates any offenders in the `staging` ring cache, recomputing the `RingVRFVerifier` if needed.
    ///
    /// This should be checked in every block with Disputes Xt.
    pub fn nullify_offenders_from_staging_ring_cache(
        &self,
        new_offenders: &[Ed25519PubKey],
    ) -> Result<(), StateManagerError> {
        let mut guard = self.ring_cache_write_guard();
        let mut staging_set_hash = None;
        if let Some(ref mut staging_entry) = guard.staging {
            let has_offender = staging_entry
                .validator_set
                .nullify_punished_validators(new_offenders);
            if has_offender {
                // Recompute the verifier and the ring root
                let verifier = RingVrfVerifier::new(&staging_entry.validator_set)?;
                let ring_root = verifier.compute_ring_root()?;
                staging_entry.verifier = verifier;
                staging_entry.ring_root = ring_root;

                let staging_set = StagingSet(staging_entry.validator_set.clone());
                staging_set_hash = Some(hash::<Blake2b256>(&staging_set.encode()?)?);
            }
        }

        drop(guard);

        if let Some(staging_set_hash) = staging_set_hash {
            self.update_last_staging_set_hash(staging_set_hash);
        }
        Ok(())
    }

    /// Returns clones of the current and staging ring cache entries.
    /// Required to support simple forking scenarios.
    pub fn ring_cache_snapshot(&self) -> (Option<RingContext>, Option<RingContext>) {
        let guard = self.ring_cache_read_guard();
        (guard.curr.clone(), guard.staging.clone())
    }

    /// Restores the ring cache entries from a snapshot.
    /// Required to support simple forking scenarios.
    pub fn restore_ring_cache_snapshot(
        &self,
        snapshot: (Option<RingContext>, Option<RingContext>),
    ) {
        let mut guard = self.ring_cache_write_guard();
        guard.curr = snapshot.0;
        guard.staging = snapshot.1;
    }

    pub async fn get_raw_state_entry(
        &self,
        state_key: &StateKey,
    ) -> Result<Option<Vec<u8>>, StateManagerError> {
        // Check the cache
        if let Some(entry) = self.cache.get_entry(state_key) {
            if let StateEntryType::Raw(octets) = entry.value.as_ref() {
                return Ok(Some(octets.clone().into_vec()));
            }
        }
        self.retrieve_state_encoded(state_key).await
    }

    /// Always retrieves state entry from the DB for test purpose.
    pub async fn get_raw_state_entry_from_db(
        &self,
        state_key: &StateKey,
    ) -> Result<Option<Vec<u8>>, StateManagerError> {
        self.retrieve_state_encoded(state_key).await
    }

    pub async fn add_raw_state_entry(
        &self,
        state_key: &StateKey,
        state_val: Vec<u8>,
    ) -> Result<(), StateManagerError> {
        // State entry must not exist to be added
        let state_exists = self.get_raw_state_entry_from_db(state_key).await?.is_some();
        if state_exists {
            return Err(StateManagerError::StateEntryAlreadyExists(hex::encode(
                state_key,
            )));
        }

        self.cache.insert_entry(
            state_key.clone(),
            CacheEntry {
                clean_snapshot: Arc::new(StateEntryType::Raw(Octets::from_vec(state_val.clone()))),
                value: Arc::new(StateEntryType::Raw(Octets::from_vec(state_val))),
                status: CacheEntryStatus::Dirty(StateMut::Add),
            },
        );
        Ok(())
    }

    pub async fn update_raw_state_entry(
        &self,
        state_key: &StateKey,
        new_val: Vec<u8>,
    ) -> Result<(), StateManagerError> {
        // State entry must exist to be updated
        let old_state = self.get_raw_state_entry_from_db(state_key).await?.ok_or(
            StateManagerError::StateKeyNotInitialized(state_key.encode_hex()),
        )?;
        self.cache.insert_entry(
            state_key.clone(),
            CacheEntry {
                clean_snapshot: Arc::new(StateEntryType::Raw(Octets::from_vec(old_state))),
                value: Arc::new(StateEntryType::Raw(Octets::from_vec(new_val))),
                status: CacheEntryStatus::Dirty(StateMut::Update),
            },
        );
        Ok(())
    }

    pub async fn remove_raw_state_entry(
        &self,
        state_key: &StateKey,
    ) -> Result<(), StateManagerError> {
        // State entry must exist to be removed
        let old_state = self.get_raw_state_entry_from_db(state_key).await?.ok_or(
            StateManagerError::StateKeyNotInitialized(state_key.encode_hex()),
        )?;
        self.cache.insert_entry(
            state_key.clone(),
            CacheEntry {
                value: Arc::new(StateEntryType::Raw(Octets::default())),
                clean_snapshot: Arc::new(StateEntryType::Raw(Octets::from_vec(old_state))),
                status: CacheEntryStatus::Dirty(StateMut::Remove),
            },
        );
        Ok(())
    }

    fn get_clean_cache_snapshot_as_state<T>(&self, state_key: &StateKey) -> Option<T>
    where
        T: StateComponent,
    {
        if let Some(entry) = self.cache.get_entry(state_key) {
            if let Some(state_entry) = T::from_entry_type(&entry.clean_snapshot) {
                return Some(state_entry.clone());
            }
        }
        None
    }

    // Note: test-only
    pub fn get_cache_entry_as_state<T>(&self, state_key: &StateKey) -> Option<T>
    where
        T: StateComponent,
    {
        if let Some(entry) = self.cache.get_entry(state_key) {
            if let CacheEntryStatus::Dirty(StateMut::Remove) = entry.status {
                return None;
            }
            if let Some(state_entry) = T::from_entry_type(&entry.value) {
                return Some(state_entry.clone());
            }
        }
        None
    }

    fn insert_clean_cache_entry_and_snapshot<T>(&self, state_key: &StateKey, state_entry: T)
    where
        T: StateComponent,
    {
        self.cache.insert_clean_entry_unless_dirty(
            state_key.clone(),
            CacheEntry::new(T::into_entry_type(state_entry)),
        );
    }

    // Note: test-only
    pub fn clear_state_cache(&self) {
        self.cache.invalidate_all();
    }

    pub async fn merkle_root(&self) -> Result<MerkleRoot, StateManagerError> {
        self.merkle_manager.get_merkle_root().await
    }

    pub async fn account_exists(&self, service_id: ServiceId) -> Result<bool, StateManagerError> {
        Ok(self.get_account_metadata(service_id).await?.is_some())
    }

    pub async fn get_account_code_hash(
        &self,
        service_id: ServiceId,
    ) -> Result<Option<CodeHash>, StateManagerError> {
        Ok(self
            .get_account_metadata(service_id)
            .await?
            .map(|metadata| metadata.code_hash))
    }

    /// The historical lookup function `Λ`
    pub async fn lookup_historical_preimage(
        &self,
        service_id: ServiceId,
        reference_timeslot: &Timeslot,
        preimage_hash: &PreimagesKey,
    ) -> Result<Option<Vec<u8>>, StateManagerError> {
        let preimage = match self
            .get_account_preimages_entry(service_id, preimage_hash)
            .await?
        {
            Some(preimage) => preimage.value,
            None => return Ok(None),
        };
        let preimage_length = preimage.len() as u32;
        let lookup_timeslots = match self
            .get_account_lookups_entry(service_id, &(preimage_hash.clone(), preimage_length))
            .await?
        {
            Some(lookup_timeslots) => lookup_timeslots.value,
            None => return Ok(None),
        };

        let valid = match lookup_timeslots.as_slice() {
            [] => false,
            [first] => first <= reference_timeslot,
            [first, second] => first <= reference_timeslot && reference_timeslot < second,
            [first, second, third] => {
                (first <= reference_timeslot && reference_timeslot < second)
                    || third <= reference_timeslot
            }
            _ => false,
        };

        if valid {
            Ok(Some(preimage.into_vec()))
        } else {
            Ok(None)
        }
    }

    pub async fn get_current_slot_sealer(&self) -> Result<SlotSealer, StateManagerError> {
        let timeslot = self.get_timeslot().await?;
        Ok(self
            .get_safrole()
            .await?
            .slot_sealers
            .get_slot_sealer(&timeslot))
    }

    pub async fn retrieve_state_encoded(
        &self,
        state_key: &StateKey,
    ) -> Result<Option<Vec<u8>>, StateManagerError> {
        let leaf_node_data = match self
            .merkle_manager
            .retrieve_state(state_key.clone())
            .await?
        {
            Some(retrieved) => retrieved,
            None => return Ok(None),
        };

        let state_encoded = match leaf_node_data {
            LeafNodeData::Embedded(data) => data,
            LeafNodeData::Regular(data_hash) => {
                let Some(entry) = self.state_db.get_entry(&data_hash).await? else {
                    return Err(StateManagerError::StateDBMissingEntry(
                        data_hash.encode_hex(),
                    ));
                };
                entry
            }
        };

        Ok(Some(state_encoded))
    }

    /// Reads a state entry from the DB and decodes it, without caching it.
    async fn retrieve_state_entry<T>(
        &self,
        state_key: &StateKey,
    ) -> Result<Option<T>, StateManagerError>
    where
        T: StateComponent,
    {
        let Some(state_data) = self.retrieve_state_encoded(state_key).await? else {
            return Ok(None);
        };
        Ok(Some(T::decode(&mut state_data.as_slice())?))
    }

    /// Collects all dirty cache entries after state transition, then prepares artifacts for
    /// the state commitment which can be staged and then commited later.
    pub async fn prepare_dirty_cache_commit(
        &self,
    ) -> Result<Option<StateCommitArtifact>, StateManagerError> {
        let dirty_cache_entries = self.cache.collect_dirty();
        tracing::debug!(
            "preparing commitment for {} dirty cache entries",
            dirty_cache_entries.len()
        );
        if dirty_cache_entries.is_empty() {
            return Ok(None);
        }

        if let Some(db_write_set_with_root) = self
            .merkle_manager
            .prepare_dirty_cache_commit(dirty_cache_entries.clone())
            .await?
        {
            // Rollback the state cache after producing the artifact
            self.rollback_dirty_cache();

            Ok(Some(StateCommitArtifact {
                db_write_set_with_root,
                dirty_cache_entries,
            }))
        } else {
            Ok(None)
        }
    }

    /// Applies state commitment of the dirty cache entries that the given `StateCommitArtifact`
    /// represents by consuming DB write sets within it.
    pub async fn apply_dirty_cache_commit(
        &self,
        artifact: &StateCommitArtifact,
    ) -> Result<(), StateManagerError> {
        // Prepare StateDB write batch
        let state_db_write_set = &artifact
            .db_write_set_with_root
            .db_write_set
            .state_db_write_set;

        let mut state_db_write_batch = WriteBatch::default();
        let mut state_writes = Vec::with_capacity(state_db_write_set.len());
        let state_db_cf = self.state_db.cf_handle()?;
        for (k, v) in state_db_write_set {
            state_writes.push((k.clone(), Some(v.clone())));
            state_db_write_batch.put_cf(state_db_cf, k.as_db_key(), v.clone().into_db_value()?);
        }

        // Commit to the MerkleDB
        self.merkle_manager
            .apply_dirty_cache_commit(artifact.db_write_set_with_root.clone())
            .await?;

        // Commit to the StateDB
        self.commit_to_state_db(state_db_write_batch, &state_writes)
            .await?;

        // Sync up the state cache with the global state.
        self.cache
            .apply_deferred_commit(&artifact.dirty_cache_entries);

        Ok(())
    }

    /// Collects all dirty cache entries after state transition, then directly commit them into
    /// `MerkleDB` and `StateDB` as a single synchronous batch write operation.
    /// After committing to the databases, marks the committed cache entries as clean.
    #[instrument(level = "debug", skip(self), name = "commit_cache")]
    pub async fn commit_dirty_cache(&self) -> Result<(), StateManagerError> {
        let dirty_entries = self.cache.collect_dirty();
        tracing::debug!("committing {} dirty cache entries", dirty_entries.len());
        if dirty_entries.is_empty() {
            return Ok(());
        }

        // Commit to MerkleDB and take the produced write set for the StateDB
        let state_db_writes = self
            .merkle_manager
            .commit_dirty_cache(dirty_entries.clone())
            .await?;

        // Commit to the StateDB
        let mut state_db_write_batch = WriteBatch::default();
        let mut state_writes = Vec::with_capacity(state_db_writes.len());
        let state_db_cf = self.state_db.cf_handle()?;
        for (k, v) in state_db_writes {
            state_writes.push((k.clone(), Some(v.clone())));
            state_db_write_batch.put_cf(state_db_cf, k.as_db_key(), v.into_db_value()?);
        }
        self.commit_to_state_db(state_db_write_batch, &state_writes)
            .await?;

        // Sync up the state cache with the global state.
        self.cache.apply_direct_commit(&dirty_entries);

        Ok(())
    }

    async fn commit_to_state_db(
        &self,
        batch: WriteBatch,
        state_writes: &[(StateHash, Option<Vec<u8>>)],
    ) -> Result<(), StateManagerError> {
        self.state_db
            .commit_write_batch_and_sync_cache(batch, state_writes)
            .await?;
        Ok(())
    }

    /// Rolls back all uncommitted state changes.
    ///
    /// This method is called to drop dirty cache entries after staging prepared DB write set.
    /// Also, this should be called by the block processor when a block fails validation.
    ///
    /// It reverts the state cache to its last known clean state, discarding the pending state changes.
    pub fn rollback_dirty_cache(&self) {
        self.cache.rollback_dirty_cache()
    }

    /// Gets a state entry prior to state mutation, by either referencing `clean_snapshot` of
    /// state cache or directly retrieving the clean value from the DB.
    /// The snapshot of an entry added since the last commit is the added value, so account entries are read by `get_clean_account_state_entry`.
    async fn get_clean_state_entry_internal<T>(
        &self,
        state_key: &StateKey,
    ) -> Result<Option<T>, StateManagerError>
    where
        T: StateComponent,
    {
        // Check the cache
        if let Some(clean_snapshot) = self.get_clean_cache_snapshot_as_state(state_key) {
            return Ok(Some(clean_snapshot));
        }

        // Retrieve the state from the DB
        let Some(state_entry) = self.retrieve_state_entry::<T>(state_key).await? else {
            return Ok(None);
        };
        // Insert the entry into the cache
        self.insert_clean_cache_entry_and_snapshot(state_key, state_entry.clone());
        Ok(Some(state_entry))
    }

    async fn get_state_entry_internal<T>(
        &self,
        state_key: &StateKey,
    ) -> Result<Option<T>, StateManagerError>
    where
        T: StateComponent,
    {
        // Check the cache
        if let Some(entry) = self.cache.get_entry(state_key) {
            // Cache entry exists and marked as removed
            if let CacheEntryStatus::Dirty(StateMut::Remove) = entry.status {
                return Ok(None);
            }

            // Special handling for the test-only `Raw` type
            if let StateEntryType::Raw(raw_octets) = entry.value.as_ref() {
                let state_entry = T::decode(&mut raw_octets.as_slice())?;
                self.insert_clean_cache_entry_and_snapshot(state_key, state_entry.clone());
                return Ok(Some(state_entry));
            }

            let state_entry =
                T::from_entry_type(&entry.value).ok_or(StateManagerError::UnexpectedEntryType)?;
            return Ok(Some(state_entry.clone()));
        }

        // The state entry not found from the cache; retrieve it from the DB
        let Some(state_entry) = self.retrieve_state_entry::<T>(state_key).await? else {
            return Ok(None);
        };
        // Insert the entry into the cache
        self.insert_clean_cache_entry_and_snapshot(state_key, state_entry.clone());
        Ok(Some(state_entry))
    }

    async fn with_mut_state_entry_internal<T, F, E>(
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
        // Only `StateMut::Update` and `StateMut::Remove` are allowed.
        if let StateMut::Add = state_mut {
            return Err(StateManagerError::WrongStateMutType);
        }

        let state_exists = self
            .get_state_entry_internal::<T>(state_key)
            .await?
            .is_some();

        if !state_exists {
            return Err(StateManagerError::StateKeyNotInitialized(
                state_key.encode_hex(),
            ));
        }

        self.cache.with_mut_entry(state_key, state_mut, f)
    }

    async fn add_state_entry_internal<T>(
        &self,
        state_key: &StateKey,
        state_entry: T,
    ) -> Result<(), StateManagerError>
    where
        T: StateComponent,
    {
        // Ensure the state entry doesn't exist.
        let state_exists = self
            .get_state_entry_internal::<T>(state_key)
            .await?
            .is_some();
        // Note: Simple state entries should be only `Add`ed in the genesis setup.
        // Also, mutation on account-related state entries (e.g., account storage entries) are
        // gated via sandboxed partial state. Since `Add` and `Update` cases are explicitly handled
        // in service STFs after accumulation, attempting to `Add` state entries that
        // already exist returns error here.
        if state_exists {
            return Err(StateManagerError::StateEntryAlreadyExists(hex::encode(
                state_key,
            )));
        }

        let state_entry_type = Arc::new(state_entry.into_entry_type());
        self.cache.insert_entry(
            state_key.clone(),
            CacheEntry {
                clean_snapshot: state_entry_type.clone(),
                value: state_entry_type,
                status: CacheEntryStatus::Dirty(StateMut::Add),
            },
        );

        Ok(())
    }

    async fn get_clean_simple_state_entry<T>(&self) -> Result<T, StateManagerError>
    where
        T: SimpleStateComponent,
    {
        let state_key = get_simple_state_key(T::STATE_KEY_CONSTANT);
        self.get_clean_state_entry_internal(&state_key)
            .await?
            .ok_or(StateManagerError::StateKeyNotInitialized(
                state_key.encode_hex(),
            )) // simple state key must be initialized
    }

    async fn get_simple_state_entry<T>(&self) -> Result<T, StateManagerError>
    where
        T: SimpleStateComponent,
    {
        let state_key = get_simple_state_key(T::STATE_KEY_CONSTANT);
        self.get_state_entry_internal(&state_key).await?.ok_or(
            StateManagerError::StateKeyNotInitialized(state_key.encode_hex()),
        ) // simple state key must be initialized
    }

    async fn with_mut_simple_state_entry<T, F, E>(
        &self,
        state_mut: StateMut,
        f: F,
    ) -> Result<(), StateManagerError>
    where
        T: SimpleStateComponent,
        F: FnOnce(&mut T) -> Result<(), E>,
        StateManagerError: From<E>,
    {
        self.with_mut_state_entry_internal(
            &get_simple_state_key(T::STATE_KEY_CONSTANT),
            state_mut,
            f,
        )
        .await
    }

    async fn add_simple_state_entry<T>(&self, state_entry: T) -> Result<(), StateManagerError>
    where
        T: SimpleStateComponent,
    {
        self.add_state_entry_internal(&get_simple_state_key(T::STATE_KEY_CONSTANT), state_entry)
            .await
    }

    async fn get_account_state_entry<T>(
        &self,
        state_key: &StateKey,
    ) -> Result<Option<T>, StateManagerError>
    where
        T: AccountStateComponent,
    {
        self.get_state_entry_internal(state_key).await // account state key could not be initialized yet
    }

    /// Gets the prior value of an account state entry (e.g. in the prior `δ`), which is the value in the DB.
    /// An entry added in the block keeps the added value as its cache snapshot, also after it is removed again.
    /// So a dirty entry is read from the DB, and not cached, because its cache slot holds the posterior value.
    async fn get_clean_account_state_entry<T>(
        &self,
        state_key: &StateKey,
    ) -> Result<Option<T>, StateManagerError>
    where
        T: AccountStateComponent,
    {
        if self
            .cache
            .get_entry(state_key)
            .is_some_and(|entry| entry.is_dirty())
        {
            return self.retrieve_state_entry(state_key).await;
        }
        self.get_clean_state_entry_internal(state_key).await // account state key could not be initialized yet
    }

    async fn with_mut_account_state_entry<T, F, E>(
        &self,
        state_key: &StateKey,
        state_mut: StateMut,
        f: F,
    ) -> Result<(), StateManagerError>
    where
        T: AccountStateComponent,
        F: FnOnce(&mut T) -> Result<(), E>,
        StateManagerError: From<E>,
    {
        self.with_mut_state_entry_internal(state_key, state_mut, f)
            .await
    }

    async fn add_account_state_entry<T>(
        &self,
        state_key: &StateKey,
        state_entry: T,
    ) -> Result<(), StateManagerError>
    where
        T: AccountStateComponent,
    {
        self.add_state_entry_internal(state_key, state_entry).await
    }

    impl_simple_state_accessors!(AuthPool, auth_pool);
    impl_simple_state_accessors!(AuthQueue, auth_queue);
    impl_simple_state_accessors!(BlockHistory, block_history);
    impl_simple_state_accessors!(SafroleState, safrole);
    impl_simple_state_accessors!(DisputesState, disputes);
    impl_simple_state_accessors!(EpochEntropy, epoch_entropy);
    impl_simple_state_accessors!(StagingSet, staging_set);
    impl_simple_state_accessors!(ActiveSet, active_set);
    impl_simple_state_accessors!(PastSet, past_set);
    impl_simple_state_accessors!(PendingReports, pending_reports);
    impl_simple_state_accessors!(Timeslot, timeslot);
    impl_simple_state_accessors!(PrivilegedServices, privileged_services);
    impl_simple_state_accessors!(OnChainStatistics, onchain_statistics);
    impl_simple_state_accessors!(AccumulateQueue, accumulate_queue);
    impl_simple_state_accessors!(AccumulateHistory, accumulate_history);
    impl_simple_state_accessors!(LastAccumulateOutputs, last_accumulate_outputs);

    pub async fn get_account_metadata(
        &self,
        service_id: ServiceId,
    ) -> Result<Option<AccountMetadata>, StateManagerError> {
        let state_key = get_account_metadata_state_key(service_id)?;
        self.get_account_state_entry(&state_key).await
    }

    pub async fn with_mut_account_metadata<F, E>(
        &self,
        state_mut: StateMut,
        service_id: ServiceId,
        f: F,
    ) -> Result<(), StateManagerError>
    where
        F: FnOnce(&mut AccountMetadata) -> Result<(), E>,
        StateManagerError: From<E>,
    {
        let state_key = get_account_metadata_state_key(service_id)?;
        self.with_mut_account_state_entry(&state_key, state_mut, f)
            .await
    }

    pub async fn add_account_metadata(
        &self,
        service_id: ServiceId,
        metadata: AccountMetadata,
    ) -> Result<(), StateManagerError> {
        let state_key = get_account_metadata_state_key(service_id)?;
        self.add_account_state_entry(&state_key, metadata).await
    }

    pub async fn get_account_storage_entry_clean(
        &self,
        service_id: ServiceId,
        storage_key: &StorageKey,
    ) -> Result<Option<AccountStorageEntry>, StateManagerError> {
        let state_key = get_account_storage_state_key(service_id, storage_key)?;
        self.get_clean_account_state_entry(&state_key).await
    }

    pub async fn get_account_storage_entry(
        &self,
        service_id: ServiceId,
        storage_key: &StorageKey,
    ) -> Result<Option<AccountStorageEntry>, StateManagerError> {
        let state_key = get_account_storage_state_key(service_id, storage_key)?;
        self.get_account_state_entry(&state_key).await
    }

    pub async fn with_mut_account_storage_entry<F, E>(
        &self,
        state_mut: StateMut,
        service_id: ServiceId,
        storage_key: &StorageKey,
        f: F,
    ) -> Result<(), StateManagerError>
    where
        F: FnOnce(&mut AccountStorageEntry) -> Result<(), E>,
        StateManagerError: From<E>,
    {
        let state_key = get_account_storage_state_key(service_id, storage_key)?;
        self.with_mut_account_state_entry(&state_key, state_mut, f)
            .await
    }

    pub async fn add_account_storage_entry(
        &self,
        service_id: ServiceId,
        storage_key: &StorageKey,
        storage_entry: AccountStorageEntry,
    ) -> Result<(), StateManagerError> {
        let state_key = get_account_storage_state_key(service_id, storage_key)?;
        self.add_account_state_entry(&state_key, storage_entry)
            .await
    }

    pub async fn get_account_preimages_entry_clean(
        &self,
        service_id: ServiceId,
        preimages_key: &PreimagesKey,
    ) -> Result<Option<AccountPreimagesEntry>, StateManagerError> {
        let state_key = get_account_preimage_state_key(service_id, preimages_key)?;
        self.get_clean_account_state_entry(&state_key).await
    }

    pub async fn get_account_preimages_entry(
        &self,
        service_id: ServiceId,
        preimages_key: &PreimagesKey,
    ) -> Result<Option<AccountPreimagesEntry>, StateManagerError> {
        let state_key = get_account_preimage_state_key(service_id, preimages_key)?;
        self.get_account_state_entry(&state_key).await
    }

    pub async fn with_mut_account_preimages_entry<F, E>(
        &self,
        state_mut: StateMut,
        service_id: ServiceId,
        preimages_key: &PreimagesKey,
        f: F,
    ) -> Result<(), StateManagerError>
    where
        F: FnOnce(&mut AccountPreimagesEntry) -> Result<(), E>,
        StateManagerError: From<E>,
    {
        let state_key = get_account_preimage_state_key(service_id, preimages_key)?;
        self.with_mut_account_state_entry(&state_key, state_mut, f)
            .await
    }

    pub async fn add_account_preimages_entry(
        &self,
        service_id: ServiceId,
        preimages_key: &PreimagesKey,
        preimages_entry: AccountPreimagesEntry,
    ) -> Result<(), StateManagerError> {
        let state_key = get_account_preimage_state_key(service_id, preimages_key)?;
        self.add_account_state_entry(&state_key, preimages_entry)
            .await
    }

    pub async fn get_account_lookups_entry_clean(
        &self,
        service_id: ServiceId,
        lookups_key: &LookupsKey,
    ) -> Result<Option<AccountLookupsEntry>, StateManagerError> {
        let state_key = get_account_lookups_state_key(service_id, lookups_key)?;
        self.get_clean_account_state_entry(&state_key).await
    }

    pub async fn get_account_lookups_entry(
        &self,
        service_id: ServiceId,
        lookups_key: &LookupsKey,
    ) -> Result<Option<AccountLookupsEntry>, StateManagerError> {
        let state_key = get_account_lookups_state_key(service_id, lookups_key)?;
        self.get_account_state_entry(&state_key).await
    }

    pub async fn with_mut_account_lookups_entry<F, E>(
        &self,
        state_mut: StateMut,
        service_id: ServiceId,
        lookups_key: LookupsKey,
        f: F,
    ) -> Result<(), StateManagerError>
    where
        F: FnOnce(&mut AccountLookupsEntry) -> Result<(), E>,
        StateManagerError: From<E>,
    {
        let state_key = get_account_lookups_state_key(service_id, &lookups_key)?;
        self.with_mut_account_state_entry(&state_key, state_mut, f)
            .await
    }

    pub async fn add_account_lookups_entry(
        &self,
        service_id: ServiceId,
        lookups_key: LookupsKey,
        lookups_entry: AccountLookupsEntry,
    ) -> Result<(), StateManagerError> {
        let state_key = get_account_lookups_state_key(service_id, &lookups_key)?;
        self.add_account_state_entry(&state_key, lookups_entry)
            .await
    }
}

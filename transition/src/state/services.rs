use crate::{error::TransitionError, state::privileges};
use fr_block::types::extrinsics::preimages::PreimagesXt;
use fr_common::{
    workloads::work_report::WorkReport, ServiceId, StateKey, UnsignedGas,
    ACCUMULATION_GAS_ALL_CORES, ACCUMULATION_GAS_PER_CORE, CORE_COUNT,
};
use fr_crypto::{hash, Blake2b256};
use fr_extrinsics::validation::preimages::PreimagesXtValidator;
use fr_limited_vec::LimitedVecError;
use fr_pvm_invocation::{
    accumulate::pipeline::accumulate_outer,
    prelude::{AccountSandbox, SandboxEntryAccessor, SandboxEntryStatus},
};
use fr_pvm_types::{invoke_results::AccumulationOutputPairs, stats::AccumulateStats};
use fr_state::{
    cache::StateMut,
    error::StateManagerError,
    manager::StateManager,
    state_utils::{
        get_account_lookups_state_key, get_account_metadata_state_key,
        get_account_preimage_state_key, get_account_storage_state_key,
    },
    types::AccountPreimagesEntry,
};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

/// Collection of all added or removed account-specific state keys of all service accounts.
///
/// Note: This is utility struct for fuzz testing to track all post-importing state entries,
/// NOT part of the Graypaper spec.
#[derive(Clone, Default)]
pub struct AccountStateChanges {
    pub inner: HashMap<ServiceId, AccountStateChange>,
}

impl AccountStateChanges {
    pub fn extend(&mut self, changes: AccountStateChanges) {
        for (service_id, change) in changes.inner.into_iter() {
            self.inner
                .entry(service_id)
                .and_modify(|e| e.extend(change.clone()))
                .or_insert(change);
        }
    }
}

/// Collection of all added or removed account-specific state keys of a specific service account.
#[derive(Clone, Default)]
pub struct AccountStateChange {
    pub added_state_keys: HashSet<StateKey>,
    pub removed_state_keys: HashSet<StateKey>,
}

impl AccountStateChange {
    pub fn extend(&mut self, change: AccountStateChange) {
        self.added_state_keys.extend(change.added_state_keys);
        self.removed_state_keys.extend(change.removed_state_keys);
    }
}

pub struct AccumulateSummary {
    pub accumulated_reports_count: usize,
    pub output_pairs: AccumulationOutputPairs,
    pub accumulate_stats: AccumulateStats,
    /// A utility field to keep track of changeset of state keys after state transitions (for fuzzing).
    pub account_state_changes: AccountStateChanges,
}

/// Processes state transitions of service accounts, `PrivilegedServices`, `StagingSet`
/// and `AuthQueue` by invoking the `accumulate` PVM entrypoint.
///
/// # Transitions
///
/// This handles the first state transition for service accounts, yielding `δ†`.
/// Also, it handles privileged service transitions, yielding `χ′`, `ι′` and `φ′`.
///
/// The following state components are copied into `AccumulatePartialState` and then mutated
/// during the `accumulate` by host functions. After the execution of the `accumulate`,
/// the mutations in `AccumulatePartialState` are copied back into the `StateManager`.
///
/// ### Service Accounts
/// - `host_write`
/// - `host_new`
/// - `host_supervisor`
/// - `host_upgrade`
/// - `host_transfer`
/// - `host_eject`
/// - `host_solicit`
/// - `host_forget`
///
/// ### Privileged Services
/// - `host_bless`
/// - `host_assign`
///
/// ### Staging Set
/// - `host_designate`
///
/// ### Auth Queue
/// - `host_assign`
pub async fn transition_on_accumulate(
    state_manager: Arc<StateManager>,
    reports: &[WorkReport], // R^*
) -> Result<AccumulateSummary, TransitionError> {
    tracing::info!("Accumulating {} reports", reports.len());
    let always_accumulate_services = &state_manager
        .get_privileged_services()
        .await?
        .always_accumulate_services;

    let gas_limit = ACCUMULATION_GAS_ALL_CORES.max(
        ACCUMULATION_GAS_PER_CORE * CORE_COUNT as UnsignedGas
            + always_accumulate_services.values().sum::<UnsignedGas>(),
    );

    let mut outer_accumulate_result = accumulate_outer(
        state_manager.clone(),
        gas_limit,
        vec![], // No deferred transfer is pending before the first round
        reports,
        always_accumulate_services,
    )
    .await
    .map_err(TransitionError::PVMInvokeError)?;

    // Collect account state change set of all services
    let mut account_state_changes = AccountStateChanges::default();

    // Transition service accounts
    for (&service_id, sandbox) in outer_accumulate_result
        .partial_state_union
        .accounts_sandbox
        .iter_mut()
    {
        let account_state_change =
            transition_service_account(state_manager.clone(), service_id, sandbox).await?;
        account_state_changes
            .inner
            .insert(service_id, account_state_change);
    }

    privileges::run_privileged_transitions(
        state_manager,
        outer_accumulate_result.partial_state_union,
    )
    .await?;

    Ok(AccumulateSummary {
        accumulated_reports_count: outer_accumulate_result.accumulated_reports_count,
        output_pairs: outer_accumulate_result.service_output_pairs,
        accumulate_stats: AccumulateStats::from_outer_accumulation(
            &reports[..outer_accumulate_result.accumulated_reports_count],
            &outer_accumulate_result.service_gas_pairs,
            &outer_accumulate_result.processed_transfers,
        ),
        account_state_changes,
    })
}

async fn transition_service_account(
    state_manager: Arc<StateManager>,
    service_id: ServiceId,
    sandbox: &mut AccountSandbox<StateManager>,
) -> Result<AccountStateChange, TransitionError> {
    // Collect account state change set of the given service
    let mut account_state_change = AccountStateChange::default();

    match &sandbox.metadata.status() {
        SandboxEntryStatus::Added => {
            state_manager
                .add_account_metadata(
                    service_id,
                    sandbox.metadata.get_cloned().ok_or(
                        TransitionError::TransitionedServiceAccountMissing(service_id),
                    )?,
                )
                .await?;
            account_state_change
                .added_state_keys
                .insert(get_account_metadata_state_key(service_id)?);
        }
        SandboxEntryStatus::Updated => {
            let metadata_updated = sandbox.metadata.get_cloned().ok_or(
                TransitionError::TransitionedServiceAccountMissing(service_id),
            )?;
            state_manager
                .with_mut_account_metadata(
                    StateMut::Update,
                    service_id,
                    |metadata| -> Result<(), StateManagerError> {
                        *metadata = metadata_updated;
                        Ok(())
                    },
                )
                .await?;
        }
        SandboxEntryStatus::Removed => {
            state_manager
                .with_mut_account_metadata(
                    StateMut::Remove,
                    service_id,
                    |_| -> Result<(), StateManagerError> { Ok(()) },
                )
                .await?;
            account_state_change
                .removed_state_keys
                .insert(get_account_metadata_state_key(service_id)?);
        }
        _ => (),
    }

    let metadata_removed = matches!(sandbox.metadata.status(), SandboxEntryStatus::Removed);

    for (k, v) in sandbox.storage.iter() {
        if metadata_removed && *v.status() != SandboxEntryStatus::Removed {
            continue;
        }
        match v.status() {
            SandboxEntryStatus::Added => {
                state_manager
                    .add_account_storage_entry(
                        service_id,
                        k,
                        v.get_cloned()
                            .ok_or(TransitionError::TransitionedServiceAccountStorageMissing(
                                service_id,
                                k.clone(),
                            ))?
                            .into_entry(),
                    )
                    .await?;
                account_state_change
                    .added_state_keys
                    .insert(get_account_storage_state_key(service_id, k)?);
            }
            SandboxEntryStatus::Updated => {
                let entry_updated = v
                    .get_cloned()
                    .ok_or(TransitionError::TransitionedServiceAccountStorageMissing(
                        service_id,
                        k.clone(),
                    ))?
                    .into_entry();
                state_manager
                    .with_mut_account_storage_entry(
                        StateMut::Update,
                        service_id,
                        k,
                        |entry| -> Result<(), StateManagerError> {
                            *entry = entry_updated;
                            Ok(())
                        },
                    )
                    .await?;
            }
            SandboxEntryStatus::Removed => {
                state_manager
                    .with_mut_account_storage_entry(
                        StateMut::Remove,
                        service_id,
                        k,
                        |_| -> Result<(), StateManagerError> { Ok(()) },
                    )
                    .await?;
                account_state_change
                    .removed_state_keys
                    .insert(get_account_storage_state_key(service_id, k)?);
            }
            _ => (),
        }
    }

    for (k, v) in sandbox.preimages.iter() {
        if metadata_removed && *v.status() != SandboxEntryStatus::Removed {
            continue;
        }
        match v.status() {
            SandboxEntryStatus::Added => {
                state_manager
                    .add_account_preimages_entry(
                        service_id,
                        k,
                        v.get_cloned().ok_or(
                            TransitionError::TransitionedServiceAccountPreimagesMissing(
                                service_id,
                                k.clone(),
                            ),
                        )?,
                    )
                    .await?;
                account_state_change
                    .added_state_keys
                    .insert(get_account_preimage_state_key(service_id, k)?);
            }
            SandboxEntryStatus::Updated => {
                let entry_updated = v.get_cloned().ok_or(
                    TransitionError::TransitionedServiceAccountPreimagesMissing(
                        service_id,
                        k.clone(),
                    ),
                )?;
                state_manager
                    .with_mut_account_preimages_entry(
                        StateMut::Update,
                        service_id,
                        k,
                        |entry| -> Result<(), StateManagerError> {
                            *entry = entry_updated;
                            Ok(())
                        },
                    )
                    .await?;
            }
            SandboxEntryStatus::Removed => {
                state_manager
                    .with_mut_account_preimages_entry(
                        StateMut::Remove,
                        service_id,
                        k,
                        |_| -> Result<(), StateManagerError> { Ok(()) },
                    )
                    .await?;
                account_state_change
                    .removed_state_keys
                    .insert(get_account_preimage_state_key(service_id, k)?);
            }
            _ => (),
        }
    }

    for (k, v) in sandbox.lookups.iter() {
        if metadata_removed && *v.status() != SandboxEntryStatus::Removed {
            continue;
        }
        match v.status() {
            SandboxEntryStatus::Added => {
                state_manager
                    .add_account_lookups_entry(
                        service_id,
                        k.clone(),
                        v.get_cloned()
                            .ok_or(TransitionError::TransitionedServiceAccountLookupsMissing(
                                service_id,
                                k.0.clone(),
                                k.1,
                            ))?
                            .into_entry(),
                    )
                    .await?;
                account_state_change
                    .added_state_keys
                    .insert(get_account_lookups_state_key(service_id, k)?);
            }
            SandboxEntryStatus::Updated => {
                let entry_updated = v
                    .get_cloned()
                    .ok_or(TransitionError::TransitionedServiceAccountLookupsMissing(
                        service_id,
                        k.0.clone(),
                        k.1,
                    ))?
                    .into_entry();
                state_manager
                    .with_mut_account_lookups_entry(
                        StateMut::Update,
                        service_id,
                        k.clone(),
                        |entry| -> Result<(), StateManagerError> {
                            *entry = entry_updated;
                            Ok(())
                        },
                    )
                    .await?;
            }
            SandboxEntryStatus::Removed => {
                state_manager
                    .with_mut_account_lookups_entry(
                        StateMut::Remove,
                        service_id,
                        k.clone(),
                        |_| -> Result<(), StateManagerError> { Ok(()) },
                    )
                    .await?;
                account_state_change
                    .removed_state_keys
                    .insert(get_account_lookups_state_key(service_id, k)?);
            }
            _ => (),
        }
    }

    Ok(account_state_change)
}

/// The second state transition function of service accounts, updating `last_accumulate_at` field of
/// all services in the accumulation statistics `I` of `transition_on_accumulate`, yielding `δ‡`.
/// `I` also holds services that only received transfers.
pub async fn transition_services_last_accumulate_at(
    state_manager: Arc<StateManager>,
    accumulated_services: &[ServiceId],
) -> Result<(), TransitionError> {
    // Mark the last accumulate timeslots of all accumulated services in the blocks.
    let curr_timeslot_index = state_manager.get_timeslot().await?.slot();
    for service_id in accumulated_services {
        // Skip a service in `I` whose account no longer exists (e.g. ejected in this block)
        if state_manager.account_exists(*service_id).await? {
            // Directly mutate account metadata
            // Note: not considering new accounts having accumulated items within the same block
            // of the creation. `StateMut` variant is always `Update` here.
            state_manager
                .with_mut_account_metadata(
                    StateMut::Update,
                    *service_id,
                    |metadata| -> Result<(), StateManagerError> {
                        metadata.last_accumulate_at = curr_timeslot_index;
                        Ok(())
                    },
                )
                .await?
        }
    }

    Ok(())
}

/// State transition function of service accounts, integrating provided `PreimagesXt` data into
/// preimage storages. Preimages must be solicited by services but not yet provided.
///
/// # Transitions
///
/// This handles the final state transition for service accounts, yielding `δ′`.
/// Once entries in `PreimagesXt` are validated, preimage octets are integrated into the
/// preimages storages of relevant service accounts and current timeslot is pushed into the
/// lookups storages to mark the preimage data being available.
///
/// Returns the state keys of the added preimage entries, which the fuzz target tracks to answer `GetState`.
pub async fn transition_services_integrate_preimages(
    state_manager: Arc<StateManager>,
    preimages_xt: &PreimagesXt,
) -> Result<AccountStateChanges, TransitionError> {
    tracing::info!("Reports: {} preimages xts", preimages_xt.len());
    // Validate preimages extrinsic data.
    let preimages_validator = PreimagesXtValidator::new(state_manager.clone());
    preimages_validator.validate(preimages_xt).await?;

    let curr_timeslot = state_manager.get_timeslot().await?;

    let mut account_state_changes = AccountStateChanges::default();
    for xt in preimages_xt.iter() {
        let preimage_data_hash = hash::<Blake2b256>(&xt.preimage_data)?;
        let preimage_data_len = xt.preimage_data_len();
        let lookups_key = (preimage_data_hash.clone(), preimage_data_len as u32);

        // Preimages that has become irrelevant after the accumulations simply get disregarded;
        // validate against `δ‡`.
        let preimage_already_integrated = state_manager
            .get_account_preimages_entry(xt.service_id, &preimage_data_hash)
            .await?
            .is_some();

        let preimage_solicited = match state_manager
            .get_account_lookups_entry(xt.service_id, &lookups_key)
            .await?
        {
            Some(entry) => entry.value.is_empty(),
            None => false,
        };

        let preimage_should_be_integrated = !preimage_already_integrated && preimage_solicited;

        if preimage_should_be_integrated {
            // Push current timeslot value to the lookup map
            match state_manager
                .with_mut_account_lookups_entry(
                    StateMut::Update,
                    xt.service_id,
                    lookups_key.clone(),
                    |entry| -> Result<(), StateManagerError> {
                        entry.value.try_push(curr_timeslot)?;
                        Ok(())
                    },
                )
                .await
            {
                Ok(_) => {}
                Err(StateManagerError::LimitedVecError(LimitedVecError::LimitedVecFull)) => {
                    return Err(TransitionError::PreimageNotSolicited(
                        xt.service_id,
                        lookups_key.0,
                        lookups_key.1,
                    ));
                }
                Err(e) => return Err(e.into()),
            }

            // Add the preimage data entry
            state_manager
                .add_account_preimages_entry(
                    xt.service_id,
                    &preimage_data_hash,
                    AccountPreimagesEntry::new(xt.preimage_data.clone()),
                )
                .await?;
            account_state_changes
                .inner
                .entry(xt.service_id)
                .or_default()
                .added_state_keys
                .insert(get_account_preimage_state_key(
                    xt.service_id,
                    &preimage_data_hash,
                )?);
        }
    }

    Ok(account_state_changes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fr_common::{CodeHash, EntropyHash, LookupsKey};
    use fr_pvm_host::context::{
        partial_state::AccumulatePartialState, AccumulateHostContext, NewAccountFields,
    };
    use fr_pvm_types::invoke_args::AccumulateInvokeArgs;
    use fr_state::{
        test_utils::init_db_and_manager,
        types::{
            AccountLookupsEntry, AccountMetadata, AccountStorageUsageDelta, StorageUsageDelta,
        },
    };
    use std::{collections::BTreeSet, error::Error};
    use tempfile::{tempdir, TempDir};

    const ACCUMULATE_HOST: ServiceId = 1;
    const EJECTED_SERVICE: ServiceId = 2;

    fn code_lookups_key() -> LookupsKey {
        (CodeHash::new([0xab; 32]), 100)
    }

    fn other_lookups_key() -> LookupsKey {
        (CodeHash::new([0xcd; 32]), 100)
    }

    /// Creates a state manager whose state holds the accumulate host, and the service to eject with two requests, one of them for its code.
    async fn state_manager_with_service_to_eject(
        temp_dir: &TempDir,
    ) -> Result<Arc<StateManager>, Box<dyn Error>> {
        let (_header_db, state_manager) = init_db_and_manager(temp_dir.path().join("db"));
        state_manager
            .add_account_metadata(ACCUMULATE_HOST, AccountMetadata::default())
            .await?;
        state_manager
            .add_account_metadata(
                EJECTED_SERVICE,
                AccountMetadata {
                    items_footprint: 4,
                    octets_footprint: 362,
                    ..Default::default()
                },
            )
            .await?;
        for lookups_key in [code_lookups_key(), other_lookups_key()] {
            state_manager
                .add_account_lookups_entry(
                    EJECTED_SERVICE,
                    lookups_key,
                    AccountLookupsEntry::default(),
                )
                .await?;
        }
        state_manager.commit_dirty_cache().await?;
        Ok(Arc::new(state_manager))
    }

    /// Creates an accumulate context that has removed the requests of the service to eject, and then ejected the service.
    async fn context_after_forget_and_eject(
        state_manager: Arc<StateManager>,
    ) -> Result<AccumulateHostContext<StateManager>, Box<dyn Error>> {
        let mut context = AccumulateHostContext::new(
            state_manager.clone(),
            AccumulatePartialState::default(),
            BTreeSet::new(),
            ACCUMULATE_HOST,
            EntropyHash::default(),
            0,
            AccumulateInvokeArgs::default(),
        )
        .await?;
        let accounts_sandbox = &mut context.partial_state.accounts_sandbox;
        for lookups_key in [code_lookups_key(), other_lookups_key()] {
            accounts_sandbox
                .remove_account_lookups_entry(state_manager.clone(), EJECTED_SERVICE, lookups_key)
                .await?;
        }
        accounts_sandbox
            .update_account_footprints(
                state_manager.clone(),
                EJECTED_SERVICE,
                AccountStorageUsageDelta {
                    lookups_delta: StorageUsageDelta::new(-2, -200),
                    ..Default::default()
                },
            )
            .await?;
        accounts_sandbox
            .eject_account(state_manager, EJECTED_SERVICE)
            .await?;
        Ok(context)
    }

    /// Commits the service accounts of the context to the state.
    async fn commit_service_accounts(
        state_manager: Arc<StateManager>,
        mut context: AccumulateHostContext<StateManager>,
    ) -> Result<(), Box<dyn Error>> {
        for (&service_id, sandbox) in context.partial_state.accounts_sandbox.iter_mut() {
            transition_service_account(state_manager.clone(), service_id, sandbox).await?;
        }
        state_manager.commit_dirty_cache().await?;
        Ok(())
    }

    #[tokio::test]
    async fn test_transition_ejected_service_modified_in_same_block() -> Result<(), Box<dyn Error>>
    {
        let temp_dir = tempdir()?;
        let state_manager = state_manager_with_service_to_eject(&temp_dir).await?;

        let context = context_after_forget_and_eject(state_manager.clone()).await?;
        commit_service_accounts(state_manager.clone(), context).await?;

        assert_eq!(
            state_manager.get_account_metadata(EJECTED_SERVICE).await?,
            None
        );
        for lookups_key in [code_lookups_key(), other_lookups_key()] {
            assert_eq!(
                state_manager
                    .get_account_lookups_entry(EJECTED_SERVICE, &lookups_key)
                    .await?,
                None
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_transition_ejected_service_modified_and_recreated_in_same_block(
    ) -> Result<(), Box<dyn Error>> {
        let temp_dir = tempdir()?;
        let state_manager = state_manager_with_service_to_eject(&temp_dir).await?;

        let mut context = context_after_forget_and_eject(state_manager.clone()).await?;
        context
            .add_new_special_account(
                state_manager.clone(),
                NewAccountFields {
                    code_hash: code_lookups_key().0,
                    supervisor_service_id: ACCUMULATE_HOST,
                    supervisor_created_at: 0,
                    balance: 301,
                    supervisor_balance: 0,
                    gas_limit_accumulate: 0,
                    gas_limit_on_transfer: 0,
                    code_lookups_key: code_lookups_key(),
                    gratis_storage_offset: 0,
                    created_at: 7,
                    last_accumulate_at: 0,
                    parent_service_id: ACCUMULATE_HOST,
                },
                EJECTED_SERVICE,
            )
            .await?;
        commit_service_accounts(state_manager.clone(), context).await?;

        let recreated_account = state_manager.get_account_metadata(EJECTED_SERVICE).await?;
        assert_eq!(
            recreated_account.map(|metadata| (metadata.created_at, metadata.balance)),
            Some((7, 301))
        );
        assert_eq!(
            state_manager
                .get_account_lookups_entry(EJECTED_SERVICE, &code_lookups_key())
                .await?,
            Some(AccountLookupsEntry::default())
        );
        // The re-created service does not inherit the other request
        assert_eq!(
            state_manager
                .get_account_lookups_entry(EJECTED_SERVICE, &other_lookups_key())
                .await?,
            None
        );
        Ok(())
    }
}

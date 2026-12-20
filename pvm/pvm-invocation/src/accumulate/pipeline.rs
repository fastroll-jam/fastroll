use crate::{
    accumulate::{AccumulateInvocation, AccumulateResult},
    error::PVMInvokeError,
};
use fr_common::{
    workloads::work_report::WorkReport, LookupsKey, Octets, ServiceId, TimeslotIndex, UnsignedGas,
};
use fr_crypto::{hash, Blake2b256};
use fr_pvm_host::context::partial_state::{
    AccountSandbox, AccountsSandboxMap, AccumulatePartialState, SandboxEntryAccessor,
};
use fr_pvm_types::{
    invoke_args::{AccumulateInputs, AccumulateInvokeArgs, AccumulateOperand, DeferredTransfer},
    invoke_results::{
        AccumulationGasPair, AccumulationGasPairs, AccumulationOutputPair, AccumulationOutputPairs,
    },
};
use fr_state::{
    manager::StateManager,
    types::{AccountPreimagesEntry, Timeslot},
};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    sync::Arc,
};
use tracing::instrument;

#[derive(Default)]
pub struct OuterAccumulationResult {
    /// `n`: The total number of work reports accumulated.
    pub accumulated_reports_count: usize,
    /// **`o′`**: The union of posterior partial state of all service accounts.
    pub partial_state_union: AccumulatePartialState<StateManager>,
    /// **`b`**: The posterior accumulation output log; pairs of service ids and accumulation output hashes.
    pub service_output_pairs: AccumulationOutputPairs,
    /// **`u`**: Pairs of service ids and gas usages.
    pub service_gas_pairs: AccumulationGasPairs,
    /// **`t`**: The deferred transfers processed in all rounds, in the order of processing.
    pub processed_transfers: Vec<DeferredTransfer>,
}

/// Counts the work reports `i` accumulated in a `Δ+` round.
///
/// They are the longest prefix of `reports` whose digest gas limits fit in `gas_limit` after `reserved_gas`, the gas of the round's deferred transfers and always-accumulate services.
#[inline]
fn max_processable_reports(
    reports: &[WorkReport],
    gas_limit: UnsignedGas,
    reserved_gas: UnsignedGas,
) -> usize {
    let mut max_processable = 0;
    let mut gas_counter = reserved_gas;

    for report in reports {
        let mut report_gas_limit: UnsignedGas = 0;
        for digest in report.digests.iter() {
            let Some(digests_gas_limit_sum) =
                report_gas_limit.checked_add(digest.accumulate_gas_limit)
            else {
                return max_processable;
            };
            report_gas_limit = digests_gas_limit_sum;
        }

        let Some(next_gas_counter) = gas_counter.checked_add(report_gas_limit) else {
            break;
        };
        if next_gas_counter > gas_limit {
            break;
        }

        gas_counter = next_gas_counter;
        max_processable += 1
    }

    max_processable
}

/// Represents `Δ+` of the GP.
#[instrument(level = "debug", skip_all, name = "acc_seq")]
pub async fn accumulate_outer(
    state_manager: Arc<StateManager>,
    gas_limit: UnsignedGas,
    mut deferred_transfers: Vec<DeferredTransfer>,
    reports: &[WorkReport],
    always_accumulate_services: &BTreeMap<ServiceId, UnsignedGas>,
) -> Result<OuterAccumulationResult, PVMInvokeError> {
    let mut always_accumulate_services = Some(always_accumulate_services.clone());
    let mut report_idx = 0usize; // i
    let mut remaining_gas_limit = gas_limit;

    let mut service_gas_pairs_flattened = Vec::new();
    let mut service_output_pairs_flattened = BTreeSet::new();
    let mut processed_transfers = Vec::new();

    // Initialize accumulate partial state
    let mut partial_state_union = AccumulatePartialState::new(state_manager.clone()).await?;

    loop {
        let has_reports_remaining = report_idx < reports.len();
        let has_deferred_transfers = !deferred_transfers.is_empty();
        if !has_reports_remaining && !has_deferred_transfers && always_accumulate_services.is_none()
        {
            break;
        }

        // All always-accumulate services must be processed in the initial loop.
        let always_accumulate_services = always_accumulate_services.take().unwrap_or_default();

        let processable_reports_prediction = if has_reports_remaining {
            let reserved_gas = checked_gas_sum(
                deferred_transfers
                    .iter()
                    .map(|transfer| transfer.gas_limit)
                    .chain(always_accumulate_services.values().copied()),
            )?;
            max_processable_reports(&reports[report_idx..], remaining_gas_limit, reserved_gas)
        } else {
            0
        };

        let reports_to_process =
            reports[report_idx..report_idx + processable_reports_prediction].to_vec();

        // **s** of `Δ+`
        let mut services_accumulating_regardless_of_transfers =
            services_with_digests(&reports_to_process);
        services_accumulating_regardless_of_transfers
            .extend(always_accumulate_services.keys().copied());

        let effective_supervisors = resolve_effective_supervisors(
            state_manager.clone(),
            &mut partial_state_union.accounts_sandbox,
            &deferred_transfers.iter().map(|t| t.to).collect(),
        )
        .await?;
        let (transfers_to_process, held_back_transfers) = partition_deferred_transfers(
            deferred_transfers,
            services_accumulating_regardless_of_transfers,
            &effective_supervisors,
        );

        if processable_reports_prediction
            + transfers_to_process.len()
            + always_accumulate_services.len()
            == 0
        {
            break;
        }

        let ParallelAccumulationResult {
            service_gas_pairs,
            new_deferred_transfers,
            service_output_pairs: output_pairs,
        } = accumulate_parallel(
            state_manager.clone(),
            Arc::new(transfers_to_process.clone()),
            Arc::new(reports_to_process),
            Arc::new(always_accumulate_services),
            &mut partial_state_union,
        )
        .await?;

        tracing::info!(
            "Δ* Executed:\n\tservice_gas_pairs: {service_gas_pairs:?}\n\tdeferred_xfers: {new_deferred_transfers:?}\n\toutput_pairs: {output_pairs:?}",
        );

        (remaining_gas_limit, deferred_transfers) = next_round_gas_limit_and_transfers(
            remaining_gas_limit,
            &service_gas_pairs,
            held_back_transfers,
            new_deferred_transfers,
        )?;
        report_idx += processable_reports_prediction;
        service_gas_pairs_flattened.extend(service_gas_pairs);
        service_output_pairs_flattened.extend(output_pairs.0);
        processed_transfers.extend(transfers_to_process);
    }

    let service_output_pairs = AccumulationOutputPairs(service_output_pairs_flattened);

    Ok(OuterAccumulationResult {
        accumulated_reports_count: report_idx,
        service_gas_pairs: service_gas_pairs_flattened,
        service_output_pairs,
        partial_state_union,
        processed_transfers,
    })
}

/// Resolves the effective supervisors at the start of a round of the services in `service_ids`, leaving out those that don't exist.
/// `accounts_sandbox` is that of the partial state union, before any result of the round is merged.
async fn resolve_effective_supervisors(
    state_manager: Arc<StateManager>,
    accounts_sandbox: &mut AccountsSandboxMap<StateManager>,
    service_ids: &BTreeSet<ServiceId>,
) -> Result<BTreeMap<ServiceId, ServiceId>, PVMInvokeError> {
    let mut effective_supervisors = BTreeMap::new();
    for &service_id in service_ids {
        if let Some(effective_supervisor) = accounts_sandbox
            .effective_supervisor(state_manager.clone(), service_id)
            .await?
        {
            effective_supervisors.insert(service_id, effective_supervisor);
        }
    }
    Ok(effective_supervisors)
}

/// Partitions the pending deferred transfers of a `Δ+` round into those to process in the round (**`t!`**) and those held back for a later round (**`tQ`**).
/// A service that processes a transfer never accumulates in the same round as its supervisor, since the received funds would be lost if its result were discarded.
///
/// `effective_supervisors` holds the destinations that exist at the start of the round.
/// A transfer to a missing destination is never held back, and burns its funds.
///
/// Represents the function `T` of the GP.
fn partition_deferred_transfers(
    deferred_transfers: Vec<DeferredTransfer>,
    services_accumulating_regardless_of_transfers: BTreeSet<ServiceId>,
    effective_supervisors: &BTreeMap<ServiceId, ServiceId>,
) -> (Vec<DeferredTransfer>, Vec<DeferredTransfer>) {
    let mut accumulating_services = services_accumulating_regardless_of_transfers; // **s** and **i**
    let mut supervisors_of_receivers = BTreeSet::new(); // supervisors of **i**, other than the receivers themselves

    deferred_transfers.into_iter().partition(|transfer| {
        let Some(&supervisor) = effective_supervisors.get(&transfer.to) else {
            return true;
        };
        let is_junior = supervisor != transfer.to;

        let runs_beside_supervisor = is_junior && accumulating_services.contains(&supervisor);
        let runs_beside_junior = supervisors_of_receivers.contains(&transfer.to);
        if runs_beside_supervisor || runs_beside_junior {
            return false;
        }

        accumulating_services.insert(transfer.to);
        if is_junior {
            supervisors_of_receivers.insert(supervisor);
        }
        true
    })
}

/// Derives the gas limit `g*` and the deferred transfers of the next `Δ+` round.
///
/// The transfers held back precede those created in this round.
/// Only the latter add their gas, since `gas_limit` still includes the gas of the former.
fn next_round_gas_limit_and_transfers(
    gas_limit: UnsignedGas,
    service_gas_pairs: &[AccumulationGasPair],
    held_back_transfers: Vec<DeferredTransfer>,
    new_deferred_transfers: Vec<DeferredTransfer>,
) -> Result<(UnsignedGas, Vec<DeferredTransfer>), PVMInvokeError> {
    let gas_used = checked_gas_sum(service_gas_pairs.iter().map(|pair| pair.gas))?;
    let new_deferred_transfer_gas = checked_gas_sum(
        new_deferred_transfers
            .iter()
            .map(|transfer| transfer.gas_limit),
    )?;
    let next_gas_limit = gas_limit
        .checked_add(new_deferred_transfer_gas)
        .ok_or(PVMInvokeError::GasOverflow)?
        .checked_sub(gas_used)
        .ok_or(PVMInvokeError::GasOverflow)?;

    let mut next_deferred_transfers = held_back_transfers;
    next_deferred_transfers.extend(new_deferred_transfers);
    Ok((next_gas_limit, next_deferred_transfers))
}

/// Sums gas values and fails on overflow.
fn checked_gas_sum(
    gas_values: impl IntoIterator<Item = UnsignedGas>,
) -> Result<UnsignedGas, PVMInvokeError> {
    gas_values
        .into_iter()
        .try_fold(0, |acc: UnsignedGas, gas| acc.checked_add(gas))
        .ok_or(PVMInvokeError::GasOverflow)
}

struct ParallelAccumulationResult {
    /// **`u*`**: Amount of gas used for each service while executing `Δ*`.
    service_gas_pairs: AccumulationGasPairs,
    /// **`t*`**: All deferred transfers created while executing `Δ*`.
    new_deferred_transfers: Vec<DeferredTransfer>,
    /// **`b*`**: All accumulation outputs created while executing `Δ*`.
    service_output_pairs: AccumulationOutputPairs,
}

/// Integrates the preimages provided by the services of a `Δ*` round into the partial state accounts sandbox.
async fn add_provided_preimages(
    state_manager: Arc<StateManager>,
    partial_state_union: &mut AccumulatePartialState<StateManager>,
    provided_images: HashSet<(ServiceId, Octets)>,
    curr_timeslot_index: TimeslotIndex,
) -> Result<(), PVMInvokeError> {
    for (service_id, octets) in provided_images {
        // Construct storage keys
        let preimages_key = hash::<Blake2b256>(&octets)?;
        let lookups_key: LookupsKey = (preimages_key.clone(), octets.len() as u32);

        // Ignore preimages for missing or removed accounts, or if the lookup request was dropped.
        if !partial_state_union
            .accounts_sandbox
            .account_exists_active(state_manager.clone(), service_id)
            .await?
        {
            continue;
        }
        let Some(lookups_entry) = partial_state_union
            .accounts_sandbox
            .get_account_lookups_entry(state_manager.clone(), service_id, &lookups_key)
            .await?
        else {
            continue;
        };
        if lookups_entry.timeslots_length() != 0 {
            continue;
        }

        // Insert an entry to the preimages storage
        partial_state_union
            .accounts_sandbox
            .insert_account_preimages_entry(
                state_manager.clone(),
                service_id,
                preimages_key,
                AccountPreimagesEntry::new(octets),
            )
            .await?;

        // Push a timeslot value to the corresponding preimages lookups entry
        partial_state_union
            .accounts_sandbox
            .push_timeslot_to_account_lookups_entry(
                state_manager.clone(),
                service_id,
                lookups_key,
                Timeslot::new(curr_timeslot_index),
            )
            .await?;
    }
    Ok(())
}

/// Represents `Δ*` of the GP.
#[instrument(level = "debug", skip_all, name = "acc_par")]
async fn accumulate_parallel(
    state_manager: Arc<StateManager>,
    prev_deferred_transfers: Arc<Vec<DeferredTransfer>>,
    reports: Arc<Vec<WorkReport>>,
    always_accumulate_services: Arc<BTreeMap<ServiceId, UnsignedGas>>,
    partial_state_union: &mut AccumulatePartialState<StateManager>,
) -> Result<ParallelAccumulationResult, PVMInvokeError> {
    tracing::info!("Δ* invoked");
    let curr_timeslot_index = state_manager.get_timeslot().await?.slot();

    // Accumulating service groups: 1) With Digests 2) Transfer Receivers 3) Always-accumulates 4) Privileged Services
    let services_with_digests = services_with_digests(&reports);
    let services_with_transfers: BTreeSet<ServiceId> =
        prev_deferred_transfers.iter().map(|t| t.to).collect();
    let always_accumulate_service_ids: BTreeSet<ServiceId> =
        always_accumulate_services.keys().cloned().collect();
    let privileged_services = BTreeSet::from_iter(
        partial_state_union
            .assign_services
            .last_confirmed
            .iter()
            .cloned()
            .chain([
                partial_state_union.registrar_service.last_confirmed,
                partial_state_union.designate_service.last_confirmed,
                partial_state_union.manager_service,
            ]),
    );
    tracing::info!("Δ* Services:\n\tWithDigests: {services_with_digests:?},\n\tWithXfers: {services_with_transfers:?},\n\tAlwaysAccumulates: {always_accumulate_service_ids:?},\n\tPrivileges: {privileged_services:?}");

    // **s** of `Δ*` equation
    let mut metered_services = services_with_digests.clone();
    metered_services.extend(services_with_transfers.clone());
    metered_services.extend(always_accumulate_service_ids.clone());

    let mut all_service_ids: BTreeSet<ServiceId> = services_with_digests;
    all_service_ids.extend(always_accumulate_service_ids);
    all_service_ids.extend(services_with_transfers);
    all_service_ids.extend(privileged_services);

    // Concurrent accumulate invocations grouped by service ids.
    let mut handles = Vec::with_capacity(all_service_ids.len());
    for service_id in all_service_ids {
        let state_manager_cloned = state_manager.clone();
        let prev_transfers_cloned = prev_deferred_transfers.clone();
        let reports_cloned = reports.clone();
        let always_accumulate_services_cloned = always_accumulate_services.clone();
        // each `Δ1` within the same `Δ*` batch has isolated view of the partial state
        let partial_state_cloned = partial_state_union.clone();

        let handle = tokio::spawn(async move {
            accumulate_single_service(
                state_manager_cloned,
                partial_state_cloned,
                prev_transfers_cloned,
                reports_cloned,
                always_accumulate_services_cloned,
                service_id,
                curr_timeslot_index,
            )
            .await
        });
        handles.push(handle);
    }

    let mut accumulate_results = BTreeMap::new();
    for handle in handles {
        if let Some(accumulate_result) = handle
            .await
            .map_err(|_| PVMInvokeError::AccumulateTaskPanicked)??
        {
            accumulate_results.insert(accumulate_result.accumulate_host, accumulate_result);
        }
    }

    merge_accumulate_results(
        state_manager,
        partial_state_union,
        accumulate_results,
        &metered_services,
        curr_timeslot_index,
    )
    .await
}

/// Merges the results of the single-service accumulations of a `Δ*` round into the `partial_state_union`.
///
/// It needs all results of the round, since the accounts at the start of the round decide the effective supervisors, the discarded results and the new accounts.
async fn merge_accumulate_results(
    state_manager: Arc<StateManager>,
    partial_state_union: &mut AccumulatePartialState<StateManager>,
    accumulate_results: BTreeMap<ServiceId, AccumulateResult<StateManager>>,
    metered_services: &BTreeSet<ServiceId>,
    curr_timeslot_index: TimeslotIndex,
) -> Result<ParallelAccumulationResult, PVMInvokeError> {
    let effective_supervisors = resolve_effective_supervisors(
        state_manager.clone(),
        &mut partial_state_union.accounts_sandbox,
        &accumulate_results
            .values()
            .flat_map(|result| result.modified_service_ids.iter().copied())
            .collect(),
    )
    .await?;

    let services_with_discarded_results =
        services_with_discarded_results(&accumulate_results, &effective_supervisors);
    // `acc(s)` of `Δ*`, in the ascending order of service ids
    let accumulate_results: Vec<AccumulateResult<StateManager>> = accumulate_results
        .into_values()
        .map(|result| {
            if services_with_discarded_results.contains(&result.accumulate_host) {
                result.discard(partial_state_union.clone())
            } else {
                result
            }
        })
        .collect();

    // **n** of `Δ*`
    let new_accounts = collect_new_accounts(
        state_manager.clone(),
        &partial_state_union.accounts_sandbox,
        &accumulate_results,
    )
    .await?;

    let mut service_gas_pairs = Vec::new();
    let mut service_output_pairs = BTreeSet::new();
    let mut new_deferred_transfers = Vec::new();
    let mut provided_preimages = HashSet::new();

    for accumulate_result in accumulate_results {
        merge_privileged_changes(partial_state_union, &accumulate_result)?;
        merge_modified_accounts(
            &mut partial_state_union.accounts_sandbox,
            &accumulate_result,
            &effective_supervisors,
        )?;

        // Note: Accumulations of privileged services are not metered (accumulate outputs / gas usages)
        if metered_services.contains(&accumulate_result.accumulate_host) {
            // Add service gas usage stats entry
            service_gas_pairs.push(AccumulationGasPair {
                service: accumulate_result.accumulate_host,
                gas: accumulate_result.gas_used,
            });

            // Add service accumulate output
            if let Some(output_hash) = accumulate_result.yielded_accumulate_hash {
                service_output_pairs.insert(AccumulationOutputPair {
                    service: accumulate_result.accumulate_host,
                    output_hash,
                });
            }

            // Add deferred transfers
            new_deferred_transfers.extend(accumulate_result.deferred_transfers);

            // Collect provided preimages
            provided_preimages.extend(accumulate_result.provided_preimages);
        }
    }
    partial_state_union.accounts_sandbox.extend(new_accounts);

    // Integrate the provided preimages after all accounts are merged, as a later merge replaces the
    // sandbox of an account, which may be the one a preimage is provided to
    add_provided_preimages(
        state_manager.clone(),
        partial_state_union,
        provided_preimages,
        curr_timeslot_index,
    )
    .await?;

    // Multiple services that are accumulated in the same `Δ*` round can produce conflicting
    // changes to the assign, designate and registrar services. So at this point, `partial_state_union`
    // may hold both `change_by_manager` from the manager service and `change_by_self` from the
    // privileged services themselves.
    //
    // If such conflicts happen, the change by the manager service wins on the privileges it changed,
    // following the `R(o, a, b)` util function of the Graypaper.
    //
    // Once the state change is confirmed, partial state change fields of the union should be cleared.
    partial_state_union.assign_services.confirm_changes();
    partial_state_union.designate_service.confirm_changes();
    partial_state_union.registrar_service.confirm_changes();

    // Clear state changes marked in `partial_state_union`, since they are resolved
    partial_state_union.clear_privileged_services_changes();

    Ok(ParallelAccumulationResult {
        service_gas_pairs,
        new_deferred_transfers,
        service_output_pairs: AccumulationOutputPairs(service_output_pairs),
    })
}

/// Finds the services whose results of a `Δ*` round are discarded, since both the service and its supervisor modified the service.
///
/// The modified services are those of the results before any of them is discarded, so a result can be discarded for a supervisor whose result is discarded too.
fn services_with_discarded_results(
    accumulate_results: &BTreeMap<ServiceId, AccumulateResult<StateManager>>,
    effective_supervisors: &BTreeMap<ServiceId, ServiceId>,
) -> BTreeSet<ServiceId> {
    let is_modified_by = |service_id: ServiceId, accumulate_host: ServiceId| {
        accumulate_results
            .get(&accumulate_host)
            .is_some_and(|result| result.modified_service_ids.contains(&service_id))
    };
    effective_supervisors
        .iter()
        .filter(|&(&service_id, &supervisor)| {
            supervisor != service_id
                && is_modified_by(service_id, service_id)
                && is_modified_by(service_id, supervisor)
        })
        .map(|(&service_id, _)| service_id)
        .collect()
}

/// Collects the accounts that the results of a `Δ*` round add, under ids that hold no account at the start of the round.
/// Fails if two services add the same id, since the block is invalid then.
async fn collect_new_accounts(
    state_manager: Arc<StateManager>,
    round_start_accounts: &AccountsSandboxMap<StateManager>,
    accumulate_results: &[AccumulateResult<StateManager>],
) -> Result<BTreeMap<ServiceId, AccountSandbox<StateManager>>, PVMInvokeError> {
    let mut new_accounts = BTreeMap::new();
    for accumulate_result in accumulate_results {
        for (&service_id, sandbox) in accumulate_result.partial_state.accounts_sandbox.iter() {
            let is_live = sandbox.metadata.as_ref().is_some();
            if !is_live
                || round_start_accounts
                    .account_exists_effective(state_manager.clone(), service_id)
                    .await?
            {
                continue;
            }
            if new_accounts.insert(service_id, sandbox.clone()).is_some() {
                return Err(PVMInvokeError::DuplicateServiceIdWithinAccumulateRound(
                    service_id,
                ));
            }
        }
    }
    Ok(new_accounts)
}

/// Merges the changes to the staging set, the auth queues and the privileged services of a single-service accumulation into the `partial_state_union`.
fn merge_privileged_changes(
    partial_state_union: &mut AccumulatePartialState<StateManager>,
    accumulate_result: &AccumulateResult<StateManager>,
) -> Result<(), PVMInvokeError> {
    let accumulate_host = accumulate_result.accumulate_host;
    let accumulate_result_partial_state = &accumulate_result.partial_state;

    // Merge StagingSet changes
    if accumulate_host == partial_state_union.designate_service.last_confirmed {
        if let Some(new_staging_set) = &accumulate_result_partial_state.new_staging_set {
            partial_state_union.new_staging_set = Some(new_staging_set.clone());
        }
    }

    // Merge AuthQueue changes
    let original_assigners = &accumulate_result_partial_state
        .assign_services
        .last_confirmed;

    // Update per-core auth queues for cores whose assigner matches the current accumulate host.
    for (core_idx, original_assigner) in original_assigners.iter().enumerate() {
        if *original_assigner == accumulate_host {
            if let (Some(source_queue), Some(union_queue)) = (
                accumulate_result_partial_state.auth_queue.0.get(core_idx),
                partial_state_union.auth_queue.0.get_mut(core_idx),
            ) {
                if union_queue != source_queue {
                    *union_queue = source_queue.clone();
                }
            }
        }
    }

    // Merge PrivilegedServices changes

    // Only the `BLESS` of the manager service changes the manager and always-accumulate services
    let manager_invoked_bless = accumulate_result_partial_state
        .assign_services
        .change_by_manager
        .is_some();
    if manager_invoked_bless {
        partial_state_union.manager_service = accumulate_result_partial_state.manager_service;
        partial_state_union.always_accumulate_services = accumulate_result_partial_state
            .always_accumulate_services
            .clone();
    }

    partial_state_union
        .assign_services
        .merge_changes_from(&accumulate_result_partial_state.assign_services)?;

    partial_state_union
        .designate_service
        .merge_changes_from(&accumulate_result_partial_state.designate_service);

    partial_state_union
        .registrar_service
        .merge_changes_from(&accumulate_result_partial_state.registrar_service);

    Ok(())
}

/// Merges the accounts that a single-service accumulation modified into `accounts_union`, if they exist at the start of the `Δ*` round.
/// They are the accumulate host and its juniors.
///
/// If a service and its supervisor both modified the service, the result of the service is discarded.
/// So at most one result holds each account to merge, and the merge order doesn't matter.
///
/// Fails if the result has no sandbox for such an account, since it neither keeps nor ejects the account then.
///
/// Represents the function `M` of the GP.
fn merge_modified_accounts(
    accounts_union: &mut AccountsSandboxMap<StateManager>,
    accumulate_result: &AccumulateResult<StateManager>,
    effective_supervisors: &BTreeMap<ServiceId, ServiceId>,
) -> Result<(), PVMInvokeError> {
    let accumulate_host = accumulate_result.accumulate_host;
    for service_id in &accumulate_result.modified_service_ids {
        // A service without an effective supervisor doesn't exist at the start of the round
        let Some(supervisor) = effective_supervisors.get(service_id) else {
            continue;
        };
        if accumulate_host != *service_id && accumulate_host != *supervisor {
            tracing::error!(
                "Service {accumulate_host} modified service {service_id}, whose effective supervisor is {supervisor}"
            );
            continue;
        }
        let sandbox = accumulate_result
            .partial_state
            .accounts_sandbox
            .get(service_id)
            .ok_or(PVMInvokeError::MissingModifiedAccountSandbox(*service_id))?;
        accounts_union.insert(*service_id, sandbox.clone());
    }
    Ok(())
}

fn services_with_digests(reports: &[WorkReport]) -> BTreeSet<ServiceId> {
    reports
        .iter()
        .flat_map(|wr| wr.digests.iter())
        .map(|wd| wd.service_id)
        .collect()
}

#[inline]
fn build_operands(reports: &[WorkReport], service_id: ServiceId) -> Vec<AccumulateOperand> {
    reports
        .iter()
        .flat_map(|wr| {
            wr.digests
                .iter()
                .filter(|wd| wd.service_id == service_id)
                .map(move |wd| AccumulateOperand {
                    work_package_hash: wr.work_package_hash().clone(),
                    segment_root: wr.segment_root().clone(),
                    authorizer_hash: wr.authorizer_hash.clone(),
                    work_item_payload_hash: wd.payload_hash.clone(),
                    accumulate_gas_limit: wd.accumulate_gas_limit,
                    refine_result: wd.refine_result.clone(),
                    auth_trace: wr.auth_trace.to_vec(),
                })
        })
        .collect()
}

#[inline]
fn extract_transfers(
    transfers: &[DeferredTransfer],
    service_id: ServiceId,
) -> Vec<DeferredTransfer> {
    transfers
        .iter()
        .filter(|&t| t.to == service_id)
        .cloned()
        .collect()
}

/// Invokes the `accumulate` PVM entrypoint for a single service.
///
/// Represents `Δ1` of the GP.
#[instrument(level = "debug", skip_all, name = "acc_one")]
async fn accumulate_single_service(
    state_manager: Arc<StateManager>,
    partial_state: AccumulatePartialState<StateManager>,
    prev_deferred_transfers: Arc<Vec<DeferredTransfer>>,
    reports: Arc<Vec<WorkReport>>,
    always_accumulate_services: Arc<BTreeMap<ServiceId, UnsignedGas>>,
    service_id: ServiceId,
    curr_timeslot_index: TimeslotIndex,
) -> Result<Option<AccumulateResult<StateManager>>, PVMInvokeError> {
    let mut gas_limit = always_accumulate_services
        .get(&service_id)
        .cloned()
        .unwrap_or(0);

    let reports_gas_aggregated = reports
        .iter()
        .flat_map(|wr| wr.digests.iter())
        .filter(|wd| wd.service_id == service_id)
        .try_fold(0u64, |acc, wd| acc.checked_add(wd.accumulate_gas_limit))
        .ok_or(PVMInvokeError::GasOverflow)?;
    gas_limit = gas_limit
        .checked_add(reports_gas_aggregated)
        .ok_or(PVMInvokeError::GasOverflow)?;

    let deferred_transfers_gas_aggregated = prev_deferred_transfers
        .iter()
        .filter(|&transfer| transfer.to == service_id)
        .try_fold(0u64, |acc, transfer| acc.checked_add(transfer.gas_limit))
        .ok_or(PVMInvokeError::GasOverflow)?;
    gas_limit = gas_limit
        .checked_add(deferred_transfers_gas_aggregated)
        .ok_or(PVMInvokeError::GasOverflow)?;

    AccumulateInvocation::<StateManager>::accumulate(
        state_manager,
        partial_state,
        &AccumulateInvokeArgs {
            curr_timeslot_index,
            accumulate_host: service_id,
            gas_limit,
            inputs: AccumulateInputs::new(
                extract_transfers(&prev_deferred_transfers, service_id),
                build_operands(&reports, service_id),
            ),
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::{accumulate_program_transferring, add_code_preimage};
    use fr_common::{
        workloads::{RefineStats, WorkDigest, WorkExecutionResult},
        Balance, ByteArray, CORE_COUNT,
    };
    use fr_pvm_host::context::{
        partial_state::{
            AccountBalance, AssignServicesPartialState, OwnedPrivilegePartialState,
            SandboxEntryStatus,
        },
        AccumulateHostContext, NewAccountFields,
    };
    use fr_state::{
        test_utils::init_db_and_manager,
        types::{
            privileges::{AssignServices, PrivilegedServices},
            AccountLookupsEntry, AccountMetadata, AuthQueue, EpochEntropy, StagingSet,
        },
    };
    use std::error::Error;

    const SERVICE_CREATED_AT: TimeslotIndex = 7;
    const ROUND_TIMESLOT: TimeslotIndex = 20;

    /// Builds a deferred transfer that needs no gas.
    fn deferred_transfer(to: ServiceId, amount: Balance) -> DeferredTransfer {
        DeferredTransfer {
            from: 100,
            to,
            credits_supervisor_balance: false,
            amount,
            memo: Default::default(),
            gas_limit: 0,
        }
    }

    /// Creates a state manager with services without code, given as `(service_id, supervisor_service_id)` pairs.
    /// Each service has a regular balance of 100.
    async fn state_manager_with_services(
        temp_dir: &tempfile::TempDir,
        services: &[(ServiceId, ServiceId)],
    ) -> Result<Arc<StateManager>, Box<dyn Error>> {
        let (_header_db, state_manager) = init_db_and_manager(temp_dir.path().join("db"));
        state_manager
            .add_timeslot(Timeslot::new(ROUND_TIMESLOT))
            .await?;
        state_manager.add_auth_queue(AuthQueue::default()).await?;
        state_manager
            .add_privileged_services(PrivilegedServices::default())
            .await?;
        for &(service_id, supervisor_service_id) in services {
            state_manager
                .add_account_metadata(
                    service_id,
                    AccountMetadata {
                        supervisor_service_id,
                        supervisor_created_at: SERVICE_CREATED_AT,
                        balance: 100,
                        created_at: SERVICE_CREATED_AT,
                        ..Default::default()
                    },
                )
                .await?;
        }
        Ok(Arc::new(state_manager))
    }

    /// Builds the result of an accumulation that adds an amount to the balance of each service in `credits`, given as `(service_id, amount)` pairs.
    async fn accumulate_result_with_credits(
        state_manager: Arc<StateManager>,
        partial_state_union: &AccumulatePartialState<StateManager>,
        accumulate_host: ServiceId,
        credits: &[(ServiceId, Balance)],
    ) -> Result<AccumulateResult<StateManager>, Box<dyn Error>> {
        let mut partial_state = partial_state_union.clone();
        // Any accumulation loads its host
        partial_state
            .accounts_sandbox
            .get_account_sandbox(state_manager.clone(), accumulate_host)
            .await?;
        for &(service_id, amount) in credits {
            partial_state
                .saturating_add_account_balance(
                    state_manager.clone(),
                    service_id,
                    AccountBalance::Regular,
                    amount,
                )
                .await?;
        }
        Ok(AccumulateResult {
            partial_state,
            modified_service_ids: credits.iter().map(|&(service_id, _)| service_id).collect(),
            accumulate_host,
            ..Default::default()
        })
    }

    /// Ejects a service, as the `EJECT` host call does.
    async fn eject_service(
        state_manager: Arc<StateManager>,
        accumulate_result: &mut AccumulateResult<StateManager>,
        service_id: ServiceId,
    ) -> Result<(), Box<dyn Error>> {
        accumulate_result
            .partial_state
            .accounts_sandbox
            .eject_account(state_manager, service_id)
            .await?;
        accumulate_result.modified_service_ids.insert(service_id);
        Ok(())
    }

    /// Creates a service under the id that the registrar picks, as the `NEW` host call does.
    async fn create_special_service(
        state_manager: Arc<StateManager>,
        accumulate_result: &mut AccumulateResult<StateManager>,
        service_id: ServiceId,
        balance: Balance,
    ) -> Result<(), Box<dyn Error>> {
        let mut context = AccumulateHostContext::new(
            state_manager.clone(),
            accumulate_result.partial_state.clone(),
            BTreeSet::new(),
            accumulate_result.accumulate_host,
            Default::default(),
            ROUND_TIMESLOT,
            AccumulateInvokeArgs::default(),
        )
        .await?;
        context
            .add_new_special_account(
                state_manager,
                NewAccountFields {
                    code_hash: Default::default(),
                    supervisor_service_id: accumulate_result.accumulate_host,
                    supervisor_created_at: SERVICE_CREATED_AT,
                    balance,
                    supervisor_balance: 0,
                    gas_limit_accumulate: 0,
                    gas_limit_on_transfer: 0,
                    code_lookups_key: LookupsKey::default(),
                    gratis_storage_offset: 0,
                    created_at: ROUND_TIMESLOT,
                    last_accumulate_at: 0,
                    parent_service_id: accumulate_result.accumulate_host,
                },
                service_id,
            )
            .await?;
        accumulate_result.partial_state = context.partial_state;
        Ok(())
    }

    /// Merges the results of metered services.
    async fn merge_metered_results(
        state_manager: Arc<StateManager>,
        partial_state_union: &mut AccumulatePartialState<StateManager>,
        accumulate_results: impl IntoIterator<Item = AccumulateResult<StateManager>>,
    ) -> Result<ParallelAccumulationResult, PVMInvokeError> {
        let accumulate_results: BTreeMap<ServiceId, AccumulateResult<StateManager>> =
            accumulate_results
                .into_iter()
                .map(|result| (result.accumulate_host, result))
                .collect();
        let metered_services = accumulate_results.keys().copied().collect();
        merge_accumulate_results(
            state_manager,
            partial_state_union,
            accumulate_results,
            &metered_services,
            ROUND_TIMESLOT,
        )
        .await
    }

    /// Reads the regular balances of the services, `None` for each service that doesn't exist.
    async fn balances<const N: usize>(
        state_manager: Arc<StateManager>,
        partial_state: &mut AccumulatePartialState<StateManager>,
        service_ids: [ServiceId; N],
    ) -> Result<[Option<Balance>; N], Box<dyn Error>> {
        let mut balances = [None; N];
        for (balance, service_id) in balances.iter_mut().zip(service_ids) {
            *balance = partial_state
                .accounts_sandbox
                .get_account_metadata(state_manager.clone(), service_id)
                .await?
                .map(|metadata| metadata.balance);
        }
        Ok(balances)
    }

    /// Builds a work report with one digest of the service per accumulate gas limit in `digest_gas_limits`.
    fn report_with_digest_gas_limits(
        service_id: ServiceId,
        digest_gas_limits: &[UnsignedGas],
    ) -> Result<WorkReport, Box<dyn Error>> {
        let digests: Vec<WorkDigest> = digest_gas_limits
            .iter()
            .map(|&accumulate_gas_limit| WorkDigest {
                service_id,
                service_code_hash: Default::default(),
                payload_hash: Default::default(),
                accumulate_gas_limit,
                refine_result: WorkExecutionResult::Output(Octets::default()),
                refine_stats: RefineStats::default(),
            })
            .collect();
        Ok(WorkReport {
            digests: digests.try_into()?,
            ..Default::default()
        })
    }

    #[test]
    fn test_max_processable_reports_with_reserved_gas() -> Result<(), Box<dyn Error>> {
        // Reports needing 30, 30 and 40 gas
        let reports = vec![
            report_with_digest_gas_limits(0, &[10, 20])?,
            report_with_digest_gas_limits(0, &[30])?,
            report_with_digest_gas_limits(0, &[40])?,
        ];
        assert_eq!(max_processable_reports(&reports, 100, 0), 3);
        // Reserving 10 gas leaves room for the first two reports only
        assert_eq!(max_processable_reports(&reports, 100, 10), 2);
        // Reserving more gas than the limit leaves room for no report
        assert_eq!(max_processable_reports(&reports, 100, 101), 0);
        Ok(())
    }

    #[test]
    fn test_partition_deferred_transfers() {
        // `C` is the junior of `B`, and `B` is the junior of `A`. `D` and `E` supervise each other.
        const A: ServiceId = 1;
        const B: ServiceId = 2;
        const C: ServiceId = 3;
        const D: ServiceId = 4;
        const E: ServiceId = 5;
        const INDEPENDENT: ServiceId = 6;
        const MISSING: ServiceId = 7;
        let effective_supervisors = BTreeMap::from([
            (A, A),
            (B, A),
            (C, B),
            (D, E),
            (E, D),
            (INDEPENDENT, INDEPENDENT),
        ]);

        // Each case has **s**, the destinations of the transfers, and the 0-based indices of those held back
        for (case, services_accumulating_regardless_of_transfers, destinations, held_back) in [
            ("no supervisor accumulates", vec![], vec![B, B], vec![]),
            ("the supervisor is in s", vec![A], vec![B], vec![0]),
            ("the supervisor is a receiver", vec![], vec![A, B], vec![1]),
            ("a junior is a receiver", vec![], vec![B, A], vec![1]),
            // The result of the junior may be discarded, as it has no transfer
            ("a junior is in s", vec![B], vec![A], vec![]),
            ("its own supervisor", vec![A], vec![A, A], vec![]),
            ("the supervisor of its supervisor", vec![A], vec![C], vec![]),
            // `B` doesn't become a receiver when its transfer is held back
            ("the supervisor is held back", vec![A], vec![B, C], vec![0]),
            ("the junior is held back", vec![A], vec![B, A], vec![0]),
            ("mutual supervisors", vec![], vec![D, E, D], vec![1]),
            // `D` accumulates anyway, so only the transfers to `E` are held back
            ("a mutual supervisor is in s", vec![D], vec![E, D], vec![0]),
            ("missing service", vec![A], vec![MISSING], vec![]),
            (
                "the order of both sides",
                vec![A],
                vec![B, INDEPENDENT, B, A, INDEPENDENT],
                vec![0, 2],
            ),
        ] {
            let transfers: Vec<DeferredTransfer> = destinations
                .into_iter()
                .zip(0..)
                .map(|(destination, index)| deferred_transfer(destination, index))
                .collect();
            let (expected_held_back_transfers, expected_transfers_to_process) = transfers
                .iter()
                .cloned()
                .partition(|transfer| held_back.contains(&transfer.amount));

            assert_eq!(
                partition_deferred_transfers(
                    transfers,
                    BTreeSet::from_iter(services_accumulating_regardless_of_transfers),
                    &effective_supervisors
                ),
                (expected_transfers_to_process, expected_held_back_transfers),
                "{case}"
            );
        }
    }

    #[test]
    fn test_next_round_gas_limit_and_transfers() -> Result<(), Box<dyn Error>> {
        let held_back_transfer = DeferredTransfer {
            gas_limit: 7,
            ..deferred_transfer(1, 0)
        };
        let new_deferred_transfer = DeferredTransfer {
            gas_limit: 5,
            ..deferred_transfer(1, 1)
        };
        let service_gas_pairs = [10, 20].map(|gas| AccumulationGasPair { service: 1, gas });

        assert_eq!(
            next_round_gas_limit_and_transfers(
                100,
                &service_gas_pairs,
                vec![held_back_transfer.clone()],
                vec![new_deferred_transfer.clone()],
            )?,
            (
                100 + 5 - 30,
                vec![held_back_transfer, new_deferred_transfer]
            )
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_accumulate_outer_holds_back_transfers() -> Result<(), Box<dyn Error>> {
        let supervisor = 1;
        let junior = 2;
        let missing_service = 3;
        let temp_dir = tempfile::tempdir()?;
        let state_manager = state_manager_with_services(
            &temp_dir,
            &[(supervisor, supervisor), (junior, supervisor)],
        )
        .await?;

        let supervisor_report = report_with_digest_gas_limits(supervisor, &[0])?;
        let always_accumulate_supervisor = BTreeMap::from([(supervisor, 0)]);
        let destinations = vec![junior, supervisor, missing_service, junior];
        // Each case has the destinations of the transfers, and their 0-based indices in the order of processing
        for (reports, always_accumulate_services, destinations, processed_order) in [
            // The supervisor accumulates in the second round, to receive its transfer
            (
                vec![],
                BTreeMap::new(),
                destinations.clone(),
                vec![0, 2, 3, 1],
            ),
            // The supervisor accumulates in the first round
            (
                vec![supervisor_report.clone()],
                BTreeMap::new(),
                destinations.clone(),
                vec![1, 2, 0, 3],
            ),
            (
                vec![],
                always_accumulate_supervisor.clone(),
                destinations,
                vec![1, 2, 0, 3],
            ),
            // The first round processes no transfer
            (
                vec![supervisor_report],
                BTreeMap::new(),
                vec![junior],
                vec![0],
            ),
            (vec![], always_accumulate_supervisor, vec![junior], vec![0]),
        ] {
            let transfers: Vec<DeferredTransfer> = destinations
                .into_iter()
                .zip(1..)
                .map(|(destination, amount)| deferred_transfer(destination, amount))
                .collect();

            let mut result = accumulate_outer(
                state_manager.clone(),
                0,
                transfers.clone(),
                &reports,
                &always_accumulate_services,
            )
            .await?;

            let expected_processed_transfers: Vec<DeferredTransfer> = processed_order
                .into_iter()
                .map(|index: usize| transfers[index].clone())
                .collect();
            assert_eq!(result.processed_transfers, expected_processed_transfers);
            let received_amount = |service_id: ServiceId| -> Balance {
                transfers
                    .iter()
                    .filter(|transfer| transfer.to == service_id)
                    .map(|transfer| transfer.amount)
                    .sum()
            };
            assert_eq!(
                balances(
                    state_manager.clone(),
                    &mut result.partial_state_union,
                    [supervisor, junior]
                )
                .await?,
                [
                    Some(100 + received_amount(supervisor)),
                    Some(100 + received_amount(junior))
                ]
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_accumulate_outer_reserves_gas_of_held_back_transfers(
    ) -> Result<(), Box<dyn Error>> {
        let supervisor = 1;
        let junior = 2;
        let temp_dir = tempfile::tempdir()?;
        let state_manager = state_manager_with_services(
            &temp_dir,
            &[(supervisor, supervisor), (junior, supervisor)],
        )
        .await?;

        let result = accumulate_outer(
            state_manager,
            10,
            vec![DeferredTransfer {
                gas_limit: 5,
                ..deferred_transfer(junior, 1)
            }],
            &[report_with_digest_gas_limits(supervisor, &[6])?],
            &BTreeMap::from([(supervisor, 0)]),
        )
        .await?;

        // The report has to wait for the transfer, though the supervisor already accumulates in the first round
        let accumulated_services: Vec<ServiceId> = result
            .service_gas_pairs
            .iter()
            .map(|pair| pair.service)
            .collect();
        assert_eq!(accumulated_services, [supervisor, junior, supervisor]);
        assert_eq!(result.accumulated_reports_count, 1);
        Ok(())
    }

    #[tokio::test]
    async fn test_accumulate_outer_processes_transfers_of_earlier_round(
    ) -> Result<(), Box<dyn Error>> {
        let sender = 1;
        let receiver = 2;
        let temp_dir = tempfile::tempdir()?;
        let state_manager = state_manager_with_services(&temp_dir, &[(receiver, receiver)]).await?;
        state_manager
            .add_epoch_entropy(EpochEntropy::default())
            .await?;
        let sender_code = accumulate_program_transferring(receiver, 5)?;
        state_manager
            .add_account_metadata(
                sender,
                AccountMetadata {
                    code_hash: add_code_preimage(&state_manager, sender, sender_code).await?,
                    // Keeps the balance above the threshold `a_t` after the transfer
                    balance: 1_000,
                    ..Default::default()
                },
            )
            .await?;

        // The first round processes the input transfer beside the sender, whose code creates `t*`.
        // The second round processes `t*`, so it follows the input transfer.
        let input_transfer = deferred_transfer(receiver, 1);
        let result = accumulate_outer(
            state_manager,
            1_000,
            vec![input_transfer.clone()],
            &[],
            &BTreeMap::from([(sender, 1_000)]),
        )
        .await?;

        assert_eq!(
            result.processed_transfers,
            [
                input_transfer,
                DeferredTransfer {
                    from: sender,
                    ..deferred_transfer(receiver, 5)
                }
            ]
        );
        Ok(())
    }

    #[test]
    fn test_services_with_discarded_results() {
        // `C` is the junior of `B`, and `B` is the junior of `A`. `D` and `E` supervise each other.
        const A: ServiceId = 1;
        const B: ServiceId = 2;
        const C: ServiceId = 3;
        const D: ServiceId = 4;
        const E: ServiceId = 5;

        // Each case has the modified services per accumulate host, and the services with discarded results
        for (case, modified_service_ids, discarded) in [
            (
                "both modify the junior",
                vec![(A, vec![B]), (B, vec![B])],
                vec![B],
            ),
            (
                "the supervisor doesn't modify the junior",
                vec![(A, vec![A]), (B, vec![A, B])],
                vec![],
            ),
            (
                "the junior doesn't modify itself",
                vec![(A, vec![A, B]), (B, vec![C])],
                vec![],
            ),
            (
                "the supervisor doesn't accumulate",
                vec![(B, vec![B])],
                vec![],
            ),
            (
                "the supervisor of the supervisor modifies the junior",
                vec![(A, vec![C]), (B, vec![B]), (C, vec![C])],
                vec![],
            ),
            // The result of `C` is discarded for that of `B`, though it is discarded for that of `A`
            (
                "both modify the junior, twice",
                vec![(A, vec![B]), (B, vec![B, C]), (C, vec![C])],
                vec![B, C],
            ),
            (
                "one mutual supervisor modifies both",
                vec![(D, vec![D, E]), (E, vec![E])],
                vec![E],
            ),
            (
                "both mutual supervisors modify one",
                vec![(D, vec![D]), (E, vec![D])],
                vec![D],
            ),
            (
                "both mutual supervisors modify both",
                vec![(D, vec![D, E]), (E, vec![D, E])],
                vec![D, E],
            ),
        ] {
            let accumulate_results = modified_service_ids
                .into_iter()
                .map(|(accumulate_host, modified_service_ids)| {
                    let accumulate_result = AccumulateResult {
                        modified_service_ids: BTreeSet::from_iter(modified_service_ids),
                        accumulate_host,
                        ..Default::default()
                    };
                    (accumulate_host, accumulate_result)
                })
                .collect();

            assert_eq!(
                services_with_discarded_results(
                    &accumulate_results,
                    &BTreeMap::from([(A, A), (B, A), (C, B), (D, E), (E, D)])
                ),
                BTreeSet::from_iter(discarded),
                "{case}"
            );
        }
    }

    #[tokio::test]
    async fn test_merge_takes_modified_accounts_of_hosts_and_juniors() -> Result<(), Box<dyn Error>>
    {
        let supervisor = 1;
        let junior = 2;
        let junior_of_junior = 3;
        let stranger = 4;
        let temp_dir = tempfile::tempdir()?;
        let state_manager = state_manager_with_services(
            &temp_dir,
            &[
                (supervisor, supervisor),
                (junior, supervisor),
                (junior_of_junior, junior),
                (stranger, stranger),
            ],
        )
        .await?;
        let mut partial_state_union = AccumulatePartialState::new(state_manager.clone()).await?;

        let mut supervisor_result = accumulate_result_with_credits(
            state_manager.clone(),
            &partial_state_union,
            supervisor,
            &[(supervisor, 1), (junior, 2), (stranger, 4)],
        )
        .await?;
        supervisor_result.modified_service_ids.remove(&stranger);
        let junior_result = accumulate_result_with_credits(
            state_manager.clone(),
            &partial_state_union,
            junior,
            &[(junior_of_junior, 8)],
        )
        .await?;
        // A stranger can't modify another service, so its result would be ignored
        let stranger_result = accumulate_result_with_credits(
            state_manager.clone(),
            &partial_state_union,
            stranger,
            &[(supervisor, 16)],
        )
        .await?;
        merge_metered_results(
            state_manager.clone(),
            &mut partial_state_union,
            [supervisor_result, junior_result, stranger_result],
        )
        .await?;

        assert_eq!(
            balances(
                state_manager,
                &mut partial_state_union,
                [supervisor, junior, junior_of_junior, stranger]
            )
            .await?,
            [101, 102, 108, 100].map(Some)
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_merge_discards_junior_result() -> Result<(), Box<dyn Error>> {
        let supervisor = 1;
        let junior = 2;
        let new_service = 10;
        let new_privileged_service = 20;
        let temp_dir = tempfile::tempdir()?;
        let state_manager = state_manager_with_services(
            &temp_dir,
            &[(supervisor, supervisor), (junior, supervisor)],
        )
        .await?;
        let provided_preimage = Octets::from_vec(vec![1, 2, 3]);
        let provided_preimage_hash = hash::<Blake2b256>(&provided_preimage)?;
        state_manager
            .add_account_lookups_entry(
                junior,
                (
                    provided_preimage_hash.clone(),
                    provided_preimage.len() as u32,
                ),
                AccountLookupsEntry::default(),
            )
            .await?;
        // The junior holds every privilege
        let round_start_partial_state = AccumulatePartialState {
            manager_service: junior,
            assign_services: AssignServicesPartialState::new(AssignServices::try_from(vec![
                junior;
                CORE_COUNT
            ])?),
            designate_service: OwnedPrivilegePartialState::new(junior),
            registrar_service: OwnedPrivilegePartialState::new(junior),
            ..AccumulatePartialState::new(state_manager.clone()).await?
        };
        let mut new_auth_queue = AuthQueue::default();
        new_auth_queue.0[0][0] = ByteArray([7; 32]);
        let new_assign_services =
            AssignServices::try_from(vec![new_privileged_service; CORE_COUNT])?;
        let new_always_accumulate_services = BTreeMap::from([(new_privileged_service, 5)]);

        for is_discarded in [false, true] {
            let mut partial_state_union = round_start_partial_state.clone();

            let mut junior_result = accumulate_result_with_credits(
                state_manager.clone(),
                &partial_state_union,
                junior,
                &[(junior, 1)],
            )
            .await?;
            junior_result.gas_used = 30;
            junior_result.yielded_accumulate_hash = Some(ByteArray([9; 32]));
            junior_result.deferred_transfers = vec![deferred_transfer(supervisor, 2)];
            junior_result.provided_preimages = HashSet::from([(junior, provided_preimage.clone())]);
            create_special_service(state_manager.clone(), &mut junior_result, new_service, 7)
                .await?;
            let junior_partial_state = &mut junior_result.partial_state;
            junior_partial_state.new_staging_set = Some(StagingSet::default());
            junior_partial_state.auth_queue = new_auth_queue.clone();
            junior_partial_state.manager_service = new_privileged_service;
            junior_partial_state.always_accumulate_services =
                new_always_accumulate_services.clone();
            junior_partial_state.assign_services.change_by_manager =
                Some(new_assign_services.clone());
            junior_partial_state
                .designate_service
                .hand_over_by_self(new_privileged_service);
            junior_partial_state
                .registrar_service
                .hand_over_by_self(new_privileged_service);

            let supervisor_credit = if is_discarded {
                (junior, 4)
            } else {
                (supervisor, 4)
            };
            let mut supervisor_result = accumulate_result_with_credits(
                state_manager.clone(),
                &partial_state_union,
                supervisor,
                &[supervisor_credit],
            )
            .await?;
            supervisor_result.gas_used = 40;
            supervisor_result.deferred_transfers = vec![deferred_transfer(supervisor, 1)];

            let merged_result = merge_metered_results(
                state_manager.clone(),
                &mut partial_state_union,
                [junior_result, supervisor_result],
            )
            .await?;

            // The gas usage and the provided preimage remain either way
            assert_eq!(
                merged_result
                    .service_gas_pairs
                    .iter()
                    .map(|pair| (pair.service, pair.gas))
                    .collect::<Vec<_>>(),
                [(supervisor, 40), (junior, 30)]
            );
            assert_eq!(
                partial_state_union
                    .accounts_sandbox
                    .get_account_preimages_entry(
                        state_manager.clone(),
                        junior,
                        &provided_preimage_hash
                    )
                    .await?
                    .map(|entry| entry.value),
                Some(provided_preimage.clone())
            );

            let transfer_amounts: Vec<Balance> = merged_result
                .new_deferred_transfers
                .iter()
                .map(|transfer| transfer.amount)
                .collect();
            let is_yielded = !merged_result.service_output_pairs.0.is_empty();
            let merged_balances = balances(
                state_manager.clone(),
                &mut partial_state_union,
                [supervisor, junior, new_service],
            )
            .await?;
            let privileged_services = PrivilegedServices {
                manager_service: partial_state_union.manager_service,
                assign_services: partial_state_union.assign_services.last_confirmed,
                designate_service: partial_state_union.designate_service.last_confirmed,
                registrar_service: partial_state_union.registrar_service.last_confirmed,
                always_accumulate_services: partial_state_union.always_accumulate_services,
            };
            if is_discarded {
                assert_eq!(merged_balances, [Some(100), Some(104), None]);
                assert_eq!(transfer_amounts, [1]);
                assert!(!is_yielded);
                assert_eq!(
                    privileged_services,
                    PrivilegedServices {
                        manager_service: junior,
                        assign_services: AssignServices::try_from(vec![junior; CORE_COUNT])?,
                        designate_service: junior,
                        registrar_service: junior,
                        always_accumulate_services: BTreeMap::new(),
                    }
                );
                assert_eq!(partial_state_union.new_staging_set, None);
                assert_eq!(partial_state_union.auth_queue, AuthQueue::default());
            } else {
                assert_eq!(merged_balances, [Some(104), Some(101), Some(7)]);
                assert_eq!(transfer_amounts, [1, 2]);
                assert!(is_yielded);
                assert_eq!(
                    privileged_services,
                    PrivilegedServices {
                        manager_service: new_privileged_service,
                        assign_services: new_assign_services.clone(),
                        designate_service: new_privileged_service,
                        registrar_service: new_privileged_service,
                        always_accumulate_services: new_always_accumulate_services.clone(),
                    }
                );
                assert_eq!(
                    partial_state_union.new_staging_set,
                    Some(StagingSet::default())
                );
                assert_eq!(partial_state_union.auth_queue, new_auth_queue);
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_merge_discards_chain_of_junior_results() -> Result<(), Box<dyn Error>> {
        let supervisor = 1;
        let junior = 2;
        let junior_of_junior = 3;
        let temp_dir = tempfile::tempdir()?;
        let state_manager = state_manager_with_services(
            &temp_dir,
            &[
                (supervisor, supervisor),
                (junior, supervisor),
                (junior_of_junior, junior),
            ],
        )
        .await?;
        let mut partial_state_union = AccumulatePartialState::new(state_manager.clone()).await?;

        let mut accumulate_results = Vec::new();
        for (accumulate_host, credits) in [
            (supervisor, vec![(junior, 1)]),
            (junior, vec![(junior, 2), (junior_of_junior, 4)]),
            (junior_of_junior, vec![(junior_of_junior, 8)]),
        ] {
            accumulate_results.push(
                accumulate_result_with_credits(
                    state_manager.clone(),
                    &partial_state_union,
                    accumulate_host,
                    &credits,
                )
                .await?,
            );
        }
        merge_metered_results(
            state_manager.clone(),
            &mut partial_state_union,
            accumulate_results,
        )
        .await?;

        // The last account keeps its balance, since no result that modifies it remains
        assert_eq!(
            balances(
                state_manager,
                &mut partial_state_union,
                [supervisor, junior, junior_of_junior]
            )
            .await?,
            [100, 101, 100].map(Some)
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_merge_follows_supervisors_changed_in_earlier_round() -> Result<(), Box<dyn Error>>
    {
        let supervisor = 1;
        let ejected_junior = 2;
        let junior_of_ejected_junior = 3;
        let handed_over_junior = 4;
        let new_supervisor = 5;
        let temp_dir = tempfile::tempdir()?;
        let state_manager = state_manager_with_services(
            &temp_dir,
            &[
                (supervisor, supervisor),
                (ejected_junior, supervisor),
                (junior_of_ejected_junior, ejected_junior),
                (handed_over_junior, supervisor),
                (new_supervisor, new_supervisor),
            ],
        )
        .await?;
        let mut partial_state_union = AccumulatePartialState::new(state_manager.clone()).await?;

        // First round
        let mut supervisor_result = accumulate_result_with_credits(
            state_manager.clone(),
            &partial_state_union,
            supervisor,
            &[(handed_over_junior, 1)],
        )
        .await?;
        supervisor_result
            .partial_state
            .accounts_sandbox
            .get_mut_account_metadata(state_manager.clone(), handed_over_junior)
            .await?
            .ok_or("The junior should exist")?
            .supervisor_service_id = new_supervisor;
        eject_service(
            state_manager.clone(),
            &mut supervisor_result,
            ejected_junior,
        )
        .await?;
        merge_metered_results(
            state_manager.clone(),
            &mut partial_state_union,
            [supervisor_result],
        )
        .await?;

        // Second round
        let mut accumulate_results = Vec::new();
        for (accumulate_host, credits) in [
            // No longer the supervisor
            (supervisor, vec![(handed_over_junior, 2)]),
            (new_supervisor, vec![(handed_over_junior, 4)]),
            // Discarded for the new supervisor
            (handed_over_junior, vec![(handed_over_junior, 8)]),
            // Its own supervisor after the ejection
            (
                junior_of_ejected_junior,
                vec![(junior_of_ejected_junior, 16)],
            ),
        ] {
            accumulate_results.push(
                accumulate_result_with_credits(
                    state_manager.clone(),
                    &partial_state_union,
                    accumulate_host,
                    &credits,
                )
                .await?,
            );
        }
        merge_metered_results(
            state_manager.clone(),
            &mut partial_state_union,
            accumulate_results,
        )
        .await?;

        assert_eq!(
            balances(
                state_manager,
                &mut partial_state_union,
                [handed_over_junior, junior_of_ejected_junior]
            )
            .await?,
            [105, 116].map(Some)
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_merge_ejected_accounts() -> Result<(), Box<dyn Error>> {
        let supervisor = 1;
        let ejected_junior = 2;
        let junior_of_ejected_junior = 3;
        let recreated_junior = 4;
        let temp_dir = tempfile::tempdir()?;
        let state_manager = state_manager_with_services(
            &temp_dir,
            &[
                (supervisor, supervisor),
                (ejected_junior, supervisor),
                (junior_of_ejected_junior, ejected_junior),
                (recreated_junior, supervisor),
            ],
        )
        .await?;
        let mut partial_state_union = AccumulatePartialState::new(state_manager.clone()).await?;

        let mut supervisor_result = accumulate_result_with_credits(
            state_manager.clone(),
            &partial_state_union,
            supervisor,
            &[(supervisor, 200)],
        )
        .await?;
        for junior in [ejected_junior, recreated_junior] {
            eject_service(state_manager.clone(), &mut supervisor_result, junior).await?;
        }
        create_special_service(
            state_manager.clone(),
            &mut supervisor_result,
            recreated_junior,
            7,
        )
        .await?;
        // Neither junior modifies itself, so their results remain
        let ejected_junior_result = accumulate_result_with_credits(
            state_manager.clone(),
            &partial_state_union,
            ejected_junior,
            &[(junior_of_ejected_junior, 8)],
        )
        .await?;
        let recreated_junior_result = accumulate_result_with_credits(
            state_manager.clone(),
            &partial_state_union,
            recreated_junior,
            &[],
        )
        .await?;
        merge_metered_results(
            state_manager.clone(),
            &mut partial_state_union,
            [
                supervisor_result,
                ejected_junior_result,
                recreated_junior_result,
            ],
        )
        .await?;

        assert_eq!(
            balances(
                state_manager,
                &mut partial_state_union,
                [
                    supervisor,
                    ejected_junior,
                    junior_of_ejected_junior,
                    recreated_junior
                ]
            )
            .await?,
            [Some(300), None, Some(108), Some(7)]
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_merge_ejected_accounts_updated_before() -> Result<(), Box<dyn Error>> {
        let supervisor = 1;
        let junior_updated_in_earlier_round = 2;
        let junior_updated_in_same_invocation = 3;
        let recreated_junior = 4;
        let temp_dir = tempfile::tempdir()?;
        let state_manager = state_manager_with_services(
            &temp_dir,
            &[
                (supervisor, supervisor),
                (junior_updated_in_earlier_round, supervisor),
                (junior_updated_in_same_invocation, supervisor),
                (recreated_junior, supervisor),
            ],
        )
        .await?;
        let mut partial_state_union = AccumulatePartialState::new(state_manager.clone()).await?;

        // First round
        let junior_result = accumulate_result_with_credits(
            state_manager.clone(),
            &partial_state_union,
            junior_updated_in_earlier_round,
            &[(junior_updated_in_earlier_round, 1)],
        )
        .await?;
        merge_metered_results(
            state_manager.clone(),
            &mut partial_state_union,
            [junior_result],
        )
        .await?;

        // Second round
        let mut supervisor_result = accumulate_result_with_credits(
            state_manager.clone(),
            &partial_state_union,
            supervisor,
            &[
                (junior_updated_in_same_invocation, 1),
                (recreated_junior, 1),
            ],
        )
        .await?;
        for junior in [
            junior_updated_in_earlier_round,
            junior_updated_in_same_invocation,
            recreated_junior,
        ] {
            eject_service(state_manager.clone(), &mut supervisor_result, junior).await?;
        }
        create_special_service(
            state_manager.clone(),
            &mut supervisor_result,
            recreated_junior,
            7,
        )
        .await?;
        merge_metered_results(
            state_manager.clone(),
            &mut partial_state_union,
            [supervisor_result],
        )
        .await?;

        assert_eq!(
            balances(
                state_manager.clone(),
                &mut partial_state_union,
                [
                    junior_updated_in_earlier_round,
                    junior_updated_in_same_invocation,
                    recreated_junior
                ]
            )
            .await?,
            [None, None, Some(7)]
        );
        // The new account replaces the one in the prior state
        assert_eq!(
            partial_state_union
                .accounts_sandbox
                .get(&recreated_junior)
                .map(|sandbox| sandbox.metadata.status()),
            Some(&SandboxEntryStatus::Updated)
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_merge_ignores_preimage_provided_to_ejected_account() -> Result<(), Box<dyn Error>>
    {
        let supervisor = 1;
        let ejected_junior = 2;
        let temp_dir = tempfile::tempdir()?;
        let state_manager = state_manager_with_services(
            &temp_dir,
            &[(supervisor, supervisor), (ejected_junior, supervisor)],
        )
        .await?;
        let provided_preimage = Octets::from_vec(vec![1, 2, 3]);
        let provided_preimage_hash = hash::<Blake2b256>(&provided_preimage)?;
        state_manager
            .add_account_lookups_entry(
                ejected_junior,
                (
                    provided_preimage_hash.clone(),
                    provided_preimage.len() as u32,
                ),
                AccountLookupsEntry::default(),
            )
            .await?;
        let mut partial_state_union = AccumulatePartialState::new(state_manager.clone()).await?;

        let mut supervisor_result = accumulate_result_with_credits(
            state_manager.clone(),
            &partial_state_union,
            supervisor,
            &[],
        )
        .await?;
        eject_service(
            state_manager.clone(),
            &mut supervisor_result,
            ejected_junior,
        )
        .await?;
        let mut junior_result = accumulate_result_with_credits(
            state_manager.clone(),
            &partial_state_union,
            ejected_junior,
            &[],
        )
        .await?;
        junior_result.provided_preimages = HashSet::from([(ejected_junior, provided_preimage)]);
        merge_metered_results(
            state_manager.clone(),
            &mut partial_state_union,
            [supervisor_result, junior_result],
        )
        .await?;

        assert!(partial_state_union
            .accounts_sandbox
            .get_account_preimages_entry(state_manager, ejected_junior, &provided_preimage_hash)
            .await?
            .is_none());
        Ok(())
    }

    #[tokio::test]
    async fn test_merge_fails_on_modified_account_without_sandbox() -> Result<(), Box<dyn Error>> {
        let supervisor = 1;
        let junior = 2;
        let temp_dir = tempfile::tempdir()?;
        let state_manager = state_manager_with_services(
            &temp_dir,
            &[(supervisor, supervisor), (junior, supervisor)],
        )
        .await?;
        let mut partial_state_union = AccumulatePartialState::new(state_manager.clone()).await?;

        let mut supervisor_result = accumulate_result_with_credits(
            state_manager.clone(),
            &partial_state_union,
            supervisor,
            &[(junior, 1)],
        )
        .await?;
        supervisor_result
            .partial_state
            .accounts_sandbox
            .remove(&junior);

        assert!(matches!(
            merge_metered_results(state_manager, &mut partial_state_union, [supervisor_result]).await,
            Err(PVMInvokeError::MissingModifiedAccountSandbox(service_id)) if service_id == junior
        ));
        Ok(())
    }

    #[tokio::test]
    async fn test_merge_new_accounts() -> Result<(), Box<dyn Error>> {
        let creator = 1;
        let other_creator = 2;
        let service_ejected_in_earlier_round = 3;
        let new_service = 10;
        let temp_dir = tempfile::tempdir()?;
        let state_manager = state_manager_with_services(
            &temp_dir,
            &[
                (creator, creator),
                (other_creator, other_creator),
                (service_ejected_in_earlier_round, creator),
            ],
        )
        .await?;

        // First round
        let mut second_round_partial_state =
            AccumulatePartialState::new(state_manager.clone()).await?;
        let mut creator_result = accumulate_result_with_credits(
            state_manager.clone(),
            &second_round_partial_state,
            creator,
            &[],
        )
        .await?;
        eject_service(
            state_manager.clone(),
            &mut creator_result,
            service_ejected_in_earlier_round,
        )
        .await?;
        merge_metered_results(
            state_manager.clone(),
            &mut second_round_partial_state,
            [creator_result],
        )
        .await?;

        // Second round
        for (other_new_service, is_duplicate) in [
            (new_service + 1, false),
            (new_service, true),
            (service_ejected_in_earlier_round, true),
        ] {
            let mut partial_state_union = second_round_partial_state.clone();
            let mut creator_result = accumulate_result_with_credits(
                state_manager.clone(),
                &partial_state_union,
                creator,
                &[(creator, 1)],
            )
            .await?;
            for (new_service_id, balance) in
                [(new_service, 7), (service_ejected_in_earlier_round, 8)]
            {
                create_special_service(
                    state_manager.clone(),
                    &mut creator_result,
                    new_service_id,
                    balance,
                )
                .await?;
            }
            let mut other_creator_result = accumulate_result_with_credits(
                state_manager.clone(),
                &partial_state_union,
                other_creator,
                &[(other_creator, 1)],
            )
            .await?;
            create_special_service(
                state_manager.clone(),
                &mut other_creator_result,
                other_new_service,
                9,
            )
            .await?;
            let merge_result = merge_metered_results(
                state_manager.clone(),
                &mut partial_state_union,
                [creator_result, other_creator_result],
            )
            .await;

            if is_duplicate {
                assert!(matches!(
                    merge_result,
                    Err(PVMInvokeError::DuplicateServiceIdWithinAccumulateRound(service_id))
                        if service_id == other_new_service
                ));
            } else {
                merge_result?;
                assert_eq!(
                    balances(
                        state_manager.clone(),
                        &mut partial_state_union,
                        [
                            new_service,
                            service_ejected_in_earlier_round,
                            other_new_service
                        ]
                    )
                    .await?,
                    [7, 8, 9].map(Some)
                );
            }
        }
        Ok(())
    }
}

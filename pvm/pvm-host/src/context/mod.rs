use crate::{
    context::partial_state::{
        AccountBalance, AccountSandbox, AccountsSandboxMap, AccumulatePartialState,
        SandboxEntryVersioned,
    },
    error::{HostCallError, PartialStateError},
    inner_vm::{InnerPVM, ProgramModule},
};
use fr_codec::prelude::*;
use fr_common::{
    Balance, CodeHash, EntropyHash, LookupsKey, Octets, ServiceId, TimeslotIndex, UnsignedGas,
    MIN_PUBLIC_SERVICE_ID, SERVICE_ACCOUNT_VERSION,
};
use fr_crypto::{hash, Blake2b256};
use fr_pvm_core::state::memory::Memory;
use fr_pvm_types::{
    common::ExportDataSegment,
    invoke_args::{
        AccumulateInvokeArgs, DeferredTransfer, IsAuthorizedInvokeArgs, RefineInvokeArgs,
    },
    invoke_results::AccumulationOutputHash,
};
use fr_state::{
    provider::HostStateProvider,
    types::{
        AccountLookupsEntry, AccountLookupsEntryExt, AccountMetadata, AssignServices,
        CoreAuthQueue, StagingSet,
    },
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    marker::PhantomData,
    sync::Arc,
};

pub mod partial_state;

pub trait AccountsSandboxHolder<S: HostStateProvider> {
    fn get_mut_accounts_sandbox(&mut self) -> &mut AccountsSandboxMap<S>;
}

/// Host context for different invocation types
#[allow(non_camel_case_types)]
#[allow(clippy::large_enum_variant)]
pub enum InvocationContext<S: HostStateProvider> {
    /// `is_authorized` host-call context (no context)
    X_I(IsAuthorizedHostContext),
    /// `refine` host-call context
    X_R(RefineHostContext),
    /// `accumulate` host-call context pair
    X_A(AccumulateHostContextPair<S>),
}

impl<S: HostStateProvider> InvocationContext<S> {
    pub fn get_refine_x(&mut self) -> Option<&RefineHostContext> {
        if let InvocationContext::X_R(ref ctx) = self {
            Some(ctx)
        } else {
            None
        }
    }

    pub fn get_mut_refine_x(&mut self) -> Option<&mut RefineHostContext> {
        if let InvocationContext::X_R(ref mut ctx) = self {
            Some(ctx)
        } else {
            None
        }
    }

    pub fn get_accumulate_x(&self) -> Option<&AccumulateHostContext<S>> {
        if let InvocationContext::X_A(ref pair) = self {
            Some(pair.get_x())
        } else {
            None
        }
    }

    pub fn get_accumulate_y(&self) -> Option<&AccumulateHostContext<S>> {
        if let InvocationContext::X_A(ref pair) = self {
            Some(pair.get_y())
        } else {
            None
        }
    }

    pub fn get_mut_accumulate_x(&mut self) -> Option<&mut AccumulateHostContext<S>> {
        if let InvocationContext::X_A(ref mut pair) = self {
            Some(pair.get_mut_x())
        } else {
            None
        }
    }

    pub fn get_mut_accumulate_y(&mut self) -> Option<&mut AccumulateHostContext<S>> {
        if let InvocationContext::X_A(ref mut pair) = self {
            Some(pair.get_mut_y())
        } else {
            None
        }
    }

    pub fn get_mut_accounts_sandbox(&mut self) -> Option<&mut AccountsSandboxMap<S>> {
        match self {
            Self::X_A(ctx_pair) => Some(ctx_pair.get_mut_accounts_sandbox()),
            _ => None,
        }
    }
}

/// `is_authorized` host state context, which holds invoke args only.
pub struct IsAuthorizedHostContext {
    /// IsAuthorized entry-point function invocation args (read-only)
    pub invoke_args: IsAuthorizedInvokeArgs,
}

impl IsAuthorizedHostContext {
    pub fn new(invoke_args: IsAuthorizedInvokeArgs) -> Self {
        Self { invoke_args }
    }
}

pub struct AccumulateHostContextPair<S: HostStateProvider> {
    pub x: Box<AccumulateHostContext<S>>,
    pub y: Box<AccumulateHostContext<S>>,
}

impl<S> AccountsSandboxHolder<S> for AccumulateHostContextPair<S>
where
    S: HostStateProvider,
{
    fn get_mut_accounts_sandbox(&mut self) -> &mut AccountsSandboxMap<S> {
        &mut self.x.partial_state.accounts_sandbox
    }
}

impl<S: HostStateProvider> AccumulateHostContextPair<S> {
    pub fn get_x(&self) -> &AccumulateHostContext<S> {
        &self.x
    }

    pub fn get_mut_x(&mut self) -> &mut AccumulateHostContext<S> {
        &mut self.x
    }

    pub fn get_y(&self) -> &AccumulateHostContext<S> {
        &self.y
    }

    pub fn get_mut_y(&mut self) -> &mut AccumulateHostContext<S> {
        &mut self.y
    }
}

pub struct NewAccountFields {
    pub code_hash: CodeHash,
    pub supervisor_service_id: ServiceId,
    pub supervisor_created_at: TimeslotIndex,
    pub balance: Balance,
    pub supervisor_balance: Balance,
    pub gas_limit_accumulate: UnsignedGas,
    pub gas_limit_on_transfer: UnsignedGas,
    pub code_lookups_key: LookupsKey,
    pub gratis_storage_offset: Balance,
    pub created_at: TimeslotIndex,
    pub last_accumulate_at: TimeslotIndex,
    pub parent_service_id: ServiceId,
}

/// Represents the contextual state maintained throughout the `accumulate` process.
///
/// This provides the necessary state to manage mutations and track changes during the accumulation.
/// The context ensures that state changes are sandboxed and isolated from the global state until
/// they are committed upon successful completion of the accumulation.
///
/// When accessing service accounts that are not subject to mutation, the `StateManager` can be used
/// to retrieve their states. Any newly created or mutated accounts during the accumulation process
/// must first be copied into the `accounts_sandbox` field of the `AccumulatePartialState` to ensure
/// proper isolation.
pub struct AccumulateHostContext<S: HostStateProvider> {
    /// `s`: Accumulate host service account index
    pub accumulate_host: ServiceId,
    /// **`u`**: Global state partially copied as an accumulation context
    pub partial_state: AccumulatePartialState<S>,
    /// **`w`**: Services modified by the accumulation, initially the accumulate host if it receives a deferred transfer.
    /// A successful host call adds each service that it mutates, even if the account stays the same (e.g. a transfer of 0).
    /// Creating a service does not add its id, and reading a service into the partial state does not either.
    pub modified_service_ids: BTreeSet<ServiceId>,
    /// `i`: Next new service account index, carefully chosen to avoid collision.
    /// In the parallelized accumulation context, each single-service accumulation has different
    /// initial values for this since accumulate host service id is used as input of the `check` function.
    pub next_new_service_id: ServiceId,
    /// **`t`**: Deferred token transfers
    pub deferred_transfers: Vec<DeferredTransfer>,
    /// `y`: Accumulation result hash
    pub yielded_accumulate_hash: Option<AccumulationOutputHash>,
    /// **`p`**: Provided preimage data
    pub provided_preimages: HashSet<(ServiceId, Octets)>,
    /// Accumulate entry-point function invocation args (read-only)
    pub invoke_args: AccumulateInvokeArgs,
    /// Current entropy value (`η0′`)
    pub curr_entropy: EntropyHash,
}

impl<S: HostStateProvider> Clone for AccumulateHostContext<S> {
    fn clone(&self) -> Self {
        Self {
            accumulate_host: self.accumulate_host,
            partial_state: self.partial_state.clone(),
            modified_service_ids: self.modified_service_ids.clone(),
            next_new_service_id: self.next_new_service_id,
            deferred_transfers: self.deferred_transfers.clone(),
            yielded_accumulate_hash: self.yielded_accumulate_hash.clone(),
            provided_preimages: self.provided_preimages.clone(),
            invoke_args: self.invoke_args.clone(),
            curr_entropy: self.curr_entropy.clone(),
        }
    }
}

impl<S: HostStateProvider> AccumulateHostContext<S> {
    pub async fn new(
        state_provider: Arc<S>,
        partial_state: AccumulatePartialState<S>,
        modified_service_ids: BTreeSet<ServiceId>,
        accumulate_host: ServiceId,
        curr_entropy: EntropyHash,
        timeslot_index: TimeslotIndex,
        invoke_args: AccumulateInvokeArgs,
    ) -> Result<Self, HostCallError> {
        Ok(Self {
            next_new_service_id: Self::initialize_new_service_id(
                state_provider,
                &partial_state,
                accumulate_host,
                curr_entropy.clone(),
                timeslot_index,
            )
            .await?,
            accumulate_host,
            partial_state,
            modified_service_ids,
            deferred_transfers: Vec::new(),
            yielded_accumulate_hash: None,
            provided_preimages: HashSet::new(),
            invoke_args,
            curr_entropy,
        })
    }

    async fn initialize_new_service_id(
        state_provider: Arc<S>,
        partial_state: &AccumulatePartialState<S>,
        accumulate_host: ServiceId,
        entropy: EntropyHash,
        timeslot_index: TimeslotIndex,
    ) -> Result<ServiceId, HostCallError> {
        let mut buf = vec![];
        accumulate_host.encode_to(&mut buf)?;
        entropy.encode_to(&mut buf)?;
        timeslot_index.encode_to(&mut buf)?;
        let source_hash = hash::<Blake2b256>(&buf[..])?;
        let hash_as_u64 = u64::decode_fixed(&mut &source_hash[..], 4)?;

        let s = MIN_PUBLIC_SERVICE_ID as u64;
        let modulus = (1u64 << 32) - s - (1 << 8);
        let initial_check_id = (hash_as_u64 % modulus)
            .checked_add(s)
            .ok_or(HostCallError::ServiceIdOverflow)?;
        let new_service_id = partial_state
            .check(state_provider, initial_check_id as ServiceId)
            .await?;
        Ok(new_service_id)
    }

    pub async fn get_accumulator_metadata(
        &mut self,
        state_provider: Arc<S>,
    ) -> Result<&AccountMetadata, HostCallError> {
        self.partial_state
            .accounts_sandbox
            .get_account_metadata(state_provider, self.accumulate_host)
            .await?
            .ok_or(HostCallError::PartialStateError(
                PartialStateError::AccumulatorAccountNotInitialized(self.accumulate_host),
            ))
    }

    #[allow(clippy::redundant_closure_call)]
    pub async fn rotate_new_account_id(
        &mut self,
        state_provider: Arc<S>,
    ) -> Result<(), HostCallError> {
        let s = MIN_PUBLIC_SERVICE_ID as u64;
        let bump = |prev_next_new_id: ServiceId| -> ServiceId {
            let modulus = (1u64 << 32) - s - (1u64 << 8);
            ((prev_next_new_id as u64 - s + 42) % modulus + s) as ServiceId
        };
        self.next_new_service_id = self
            .partial_state
            .check(state_provider, bump(self.next_new_service_id))
            .await?;
        Ok(())
    }

    pub fn add_deferred_transfer(&mut self, transfer: DeferredTransfer) {
        self.deferred_transfers.push(transfer);
    }

    /// Used by `BLESS` host call of the manager service
    pub fn assign_new_privileged_services(
        &mut self,
        manager_service: ServiceId,
        assign_services: AssignServices,
        designate_service: ServiceId,
        registrar_service: ServiceId,
        always_accumulate_services: BTreeMap<ServiceId, UnsignedGas>,
    ) {
        self.partial_state.manager_service = manager_service;
        self.partial_state.assign_services.change_by_manager = Some(assign_services);
        self.partial_state.designate_service.change_by_manager = Some(designate_service);
        self.partial_state.registrar_service.change_by_manager = Some(registrar_service);
        self.partial_state.always_accumulate_services = always_accumulate_services;
    }

    /// Used by `BLESS` host call of a service other than the manager, which hands over only the roles it holds.
    /// Each of `assign_services`, `designate_service` and `registrar_service` that differs from the current partial state is handed over.
    pub fn hand_over_held_privileged_services(
        &mut self,
        assign_services: &AssignServices,
        designate_service: ServiceId,
        registrar_service: ServiceId,
    ) {
        for (core_index, &assign_service) in assign_services.iter().enumerate() {
            if assign_service
                != self
                    .partial_state
                    .assign_services
                    .current_of_core(core_index)
            {
                self.assign_new_core_assign_service(core_index, assign_service);
            }
        }
        if designate_service != self.partial_state.designate_service.current() {
            self.partial_state
                .designate_service
                .hand_over_by_self(designate_service);
        }
        if registrar_service != self.partial_state.registrar_service.current() {
            self.partial_state
                .registrar_service
                .hand_over_by_self(registrar_service);
        }
    }

    /// Used by `ASSIGN` host call, and by `BLESS` host call of an assign service
    pub fn assign_new_core_assign_service(&mut self, core_index: usize, assign_service: ServiceId) {
        self.partial_state
            .assign_services
            .hand_over_by_self(core_index, assign_service);
    }

    /// Used by `ASSIGN` host call
    pub fn assign_core_auth_queue(&mut self, core_index: usize, core_auth_queue: CoreAuthQueue) {
        self.partial_state.auth_queue.0[core_index] = core_auth_queue;
    }

    /// Used by `DESIGNATE` host call
    pub fn assign_new_staging_set(&mut self, staging_set: StagingSet) {
        self.partial_state.new_staging_set = Some(staging_set);
    }

    pub async fn subtract_accumulator_balance(
        &mut self,
        state_provider: Arc<S>,
        amount: Balance,
    ) -> Result<(), HostCallError> {
        self.partial_state
            .subtract_account_balance(
                state_provider,
                self.accumulate_host,
                AccountBalance::Regular,
                amount,
            )
            .await?;
        Ok(())
    }

    pub async fn add_accumulator_balance(
        &mut self,
        state_provider: Arc<S>,
        amount: Balance,
    ) -> Result<(), HostCallError> {
        self.partial_state
            .add_account_balance(state_provider, self.accumulate_host, amount)
            .await?;
        Ok(())
    }

    /// Adds a new _regular_ service account with the `next_new_service_id`
    /// kept in the accumulation context.
    pub async fn add_new_regular_account(
        &mut self,
        state_provider: Arc<S>,
        new_account_fields: NewAccountFields,
    ) -> Result<ServiceId, HostCallError> {
        self.add_new_account_internal(state_provider, new_account_fields, self.next_new_service_id)
            .await
    }

    /// Adds a new _special_ service account to the partial state, which have small IDs and can be
    /// added via registrar service.
    pub async fn add_new_special_account(
        &mut self,
        state_provider: Arc<S>,
        new_account_fields: NewAccountFields,
        special_service_id: ServiceId,
    ) -> Result<ServiceId, HostCallError> {
        self.add_new_account_internal(state_provider, new_account_fields, special_service_id)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn add_new_account_internal(
        &mut self,
        state_provider: Arc<S>,
        new_account_fields: NewAccountFields,
        new_service_id: ServiceId,
    ) -> Result<ServiceId, HostCallError> {
        let code_length = new_account_fields.code_lookups_key.clone().1;
        let new_metadata = AccountMetadata {
            version: SERVICE_ACCOUNT_VERSION,
            code_hash: new_account_fields.code_hash,
            supervisor_service_id: new_account_fields.supervisor_service_id,
            supervisor_created_at: new_account_fields.supervisor_created_at,
            balance: new_account_fields.balance,
            supervisor_balance: new_account_fields.supervisor_balance,
            gas_limit_accumulate: new_account_fields.gas_limit_accumulate,
            gas_limit_on_transfer: new_account_fields.gas_limit_on_transfer,
            octets_footprint: 81 + code_length as u64,
            gratis_storage_offset: new_account_fields.gratis_storage_offset,
            items_footprint: 2,
            created_at: new_account_fields.created_at,
            last_accumulate_at: new_account_fields.last_accumulate_at,
            parent_service_id: new_account_fields.parent_service_id,
        };
        // An id ejected in an earlier round of this block is still in the prior state.
        // The new account replaces it there and keeps the removals of the ejected account's items.
        let ejected_account = match self.partial_state.accounts_sandbox.remove(&new_service_id) {
            Some(account) if account.is_ejected().await => Some(account),
            _ => None,
        };
        let new_account = match ejected_account {
            Some(ejected_account) => AccountSandbox {
                metadata: match ejected_account.metadata.clean_snapshot {
                    Some(ejected_metadata) => {
                        SandboxEntryVersioned::new_updated(new_metadata, ejected_metadata)
                    }
                    None => SandboxEntryVersioned::new_added(new_metadata),
                },
                storage: ejected_account.storage,
                preimages: ejected_account.preimages,
                lookups: ejected_account.lookups,
                _phantom: PhantomData,
            },
            None => AccountSandbox {
                metadata: SandboxEntryVersioned::new_added(new_metadata),
                storage: HashMap::new(),
                preimages: HashMap::new(),
                lookups: HashMap::new(),
                _phantom: PhantomData,
            },
        };

        self.partial_state
            .accounts_sandbox
            .insert(new_service_id, new_account);

        // Lookups dictionary entry for the code hash preimage entry
        let code_lookups_entry = AccountLookupsEntryExt::from_entry(
            new_account_fields.code_lookups_key.clone(),
            AccountLookupsEntry::default(),
        );

        self.partial_state
            .accounts_sandbox
            .insert_account_lookups_entry(
                state_provider,
                new_service_id,
                new_account_fields.code_lookups_key,
                code_lookups_entry,
            )
            .await?;

        Ok(new_service_id)
    }

    pub async fn update_accumulator_metadata(
        &mut self,
        state_provider: Arc<S>,
        code_hash: CodeHash,
        gas_limit_accumulate: UnsignedGas,
        gas_limit_on_transfer: UnsignedGas,
    ) -> Result<(), HostCallError> {
        let accumulator_metadata = self
            .partial_state
            .accounts_sandbox
            .get_mut_account_metadata(state_provider.clone(), self.accumulate_host)
            .await?
            .ok_or(HostCallError::PartialStateError(
                PartialStateError::AccumulatorAccountNotInitialized(self.accumulate_host),
            ))?;

        accumulator_metadata.code_hash = code_hash;
        accumulator_metadata.gas_limit_accumulate = gas_limit_accumulate;
        accumulator_metadata.gas_limit_on_transfer = gas_limit_on_transfer;

        self.partial_state
            .accounts_sandbox
            .mark_account_metadata_updated(state_provider, self.accumulate_host)
            .await?;
        Ok(())
    }
}

#[derive(Clone, Default)]
pub struct RefineHostContext {
    /// **`m`**: Inner PVM instances
    pub(crate) pvm_instances: HashMap<usize, InnerPVM>,
    /// **`c`**: Compiled program modules by handle
    pub(crate) program_modules: HashMap<usize, ProgramModule>,
    /// **`e`**: Export data segments
    pub export_segments: Vec<ExportDataSegment>,
    /// Entropy value that can be used in off-chain refine stage
    /// TODO: inject proper refine entropy (placeholder for now)
    pub refine_entropy: EntropyHash,
    /// Refine entry-point function invocation args (read-only)
    pub invoke_args: RefineInvokeArgs,
}

impl RefineHostContext {
    pub fn new_with_invoke_args(invoke_args: RefineInvokeArgs) -> Self {
        Self {
            invoke_args,
            ..Default::default()
        }
    }

    pub fn get_inner_vm_memory(&self, vm_instance_id: usize) -> Option<&Memory> {
        self.pvm_instances.get(&vm_instance_id).map(|vm| &vm.memory)
    }

    pub fn get_mut_inner_vm_memory(&mut self, vm_instance_id: usize) -> Option<&mut Memory> {
        self.pvm_instances
            .get_mut(&vm_instance_id)
            .map(|vm| &mut vm.memory)
    }

    /// Adds an inner VM under the smallest id that no inner VM holds (`n` of `machine`) and returns the id.
    pub(crate) fn add_pvm_instance(&mut self, pvm: InnerPVM) -> usize {
        let id = smallest_unused_id(self.pvm_instances.len(), |id| {
            self.pvm_instances.contains_key(&id)
        });
        self.pvm_instances.insert(id, pvm);
        id
    }

    pub(crate) fn remove_pvm_instance(&mut self, id: usize) -> Option<InnerPVM> {
        self.pvm_instances.remove(&id)
    }

    /// Adds a program module under the smallest handle that is not in use (`k` of `compile`) and returns the handle.
    pub(crate) fn add_program_module(&mut self, module: ProgramModule) -> usize {
        let handles_in_use = self.module_handles_in_use();
        let handle = smallest_unused_id(handles_in_use.len(), |handle| {
            handles_in_use.contains(&handle)
        });
        self.program_modules.insert(handle, module);
        handle
    }

    pub(crate) fn remove_program_module(&mut self, handle: usize) -> Option<ProgramModule> {
        self.program_modules.remove(&handle)
    }

    /// Collects the module handles in use (**`H`** of `compile`), which are those of the program modules and those that inner VMs hold.
    pub(crate) fn module_handles_in_use(&self) -> HashSet<usize> {
        self.program_modules
            .keys()
            .copied()
            .chain(self.pvm_instances.values().map(|pvm| pvm.module_handle))
            .collect()
    }
}

/// Finds the smallest id that is not used, where `used_id_count` ids are used in total.
fn smallest_unused_id(used_id_count: usize, is_used: impl Fn(usize) -> bool) -> usize {
    // When every id below the count is used, those are all the used ids and the count itself is unused
    (0..used_id_count)
        .find(|&id| !is_used(id))
        .unwrap_or(used_id_count)
}

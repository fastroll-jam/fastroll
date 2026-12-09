#![allow(dead_code)]
use crate::{
    context::{
        partial_state::{
            AccumulatePartialState, AssignServicesPartialState, OwnedPrivilegePartialState,
        },
        AccumulateHostContext, AccumulateHostContextPair, InvocationContext,
        IsAuthorizedHostContext, RefineHostContext,
    },
    inner_vm::{InnerPVM, ProgramModule},
};
use async_trait::async_trait;
use fr_common::{
    Balance, CoreIndex, EntropyHash, LookupsKey, Octets, PreimagesKey, ServiceId, SignedGas,
    StorageKey, TimeslotIndex,
};
use fr_pvm_core::state::{
    memory::{AccessType, Memory},
    vm_state::VMState,
};
use fr_pvm_types::{
    common::{MemAddress, RegValue},
    constants::{MEMORY_SIZE, PAGE_SIZE, REGISTERS_COUNT},
    invoke_args::AccumulateInvokeArgs,
};
use fr_state::{
    error::StateManagerError,
    provider::HostStateProvider,
    types::{
        privileges::PrivilegedServices, AccountLookupsEntry, AccountMetadata,
        AccountPreimagesEntry, AccountStorageEntry, AuthQueue, Timeslot,
    },
};
use std::{
    collections::{BTreeSet, HashMap},
    error::Error,
    ops::Range,
    sync::Arc,
};

/// An offset of `2^32`, beyond the 32-bit memory. The empty range of size 0 there is still readable and writable.
pub(crate) const OFFSET_BEYOND_MEMORY: RegValue = 1 << 32;

#[derive(Default)]
struct MockAccountState {
    metadata: AccountMetadata,
    storage: HashMap<StorageKey, AccountStorageEntry>,
    preimages: HashMap<PreimagesKey, AccountPreimagesEntry>,
    lookups: HashMap<LookupsKey, AccountLookupsEntry>,
}

impl MockAccountState {
    fn new_with_account_metadata(metadata: AccountMetadata) -> Self {
        Self {
            metadata,
            ..Default::default()
        }
    }
}

#[derive(Default)]
pub(crate) struct MockStateManager {
    accounts: HashMap<ServiceId, MockAccountState>,
    /// Historical preimages, each available only at one reference timeslot
    historical_preimages: HashMap<(ServiceId, TimeslotIndex, PreimagesKey), Vec<u8>>,
    privileges: PrivilegedServices,
    auth_queue: AuthQueue,
}

#[async_trait]
impl HostStateProvider for MockStateManager {
    async fn get_privileged_services(&self) -> Result<PrivilegedServices, StateManagerError> {
        Ok(self.privileges.clone())
    }

    async fn get_auth_queue(&self) -> Result<AuthQueue, StateManagerError> {
        Ok(self.auth_queue.clone())
    }

    async fn account_exists(&self, service_id: ServiceId) -> Result<bool, StateManagerError> {
        Ok(self.accounts.contains_key(&service_id))
    }

    async fn get_account_metadata(
        &self,
        service_id: ServiceId,
    ) -> Result<Option<AccountMetadata>, StateManagerError> {
        Ok(self
            .accounts
            .get(&service_id)
            .map(|account| account.metadata.clone()))
    }

    async fn get_account_storage_entry(
        &self,
        service_id: ServiceId,
        storage_key: &StorageKey,
    ) -> Result<Option<AccountStorageEntry>, StateManagerError> {
        Ok(self
            .accounts
            .get(&service_id)
            .and_then(|account| account.storage.get(storage_key).cloned()))
    }

    async fn get_account_preimages_entry(
        &self,
        service_id: ServiceId,
        preimages_key: &PreimagesKey,
    ) -> Result<Option<AccountPreimagesEntry>, StateManagerError> {
        Ok(self
            .accounts
            .get(&service_id)
            .and_then(|account| account.preimages.get(preimages_key).cloned()))
    }

    async fn get_account_lookups_entry(
        &self,
        service_id: ServiceId,
        lookups_key: &LookupsKey,
    ) -> Result<Option<AccountLookupsEntry>, StateManagerError> {
        Ok(self
            .accounts
            .get(&service_id)
            .and_then(|account| account.lookups.get(lookups_key).cloned()))
    }

    async fn lookup_historical_preimage(
        &self,
        service_id: ServiceId,
        reference_timeslot: &Timeslot,
        preimage_hash: &PreimagesKey,
    ) -> Result<Option<Vec<u8>>, StateManagerError> {
        Ok(self
            .historical_preimages
            .get(&(service_id, reference_timeslot.0, preimage_hash.clone()))
            .cloned())
    }
}

impl MockStateManager {
    pub(crate) fn builder() -> Self {
        Self::default()
    }

    pub(crate) fn with_privileged_services(mut self, privileges: PrivilegedServices) -> Self {
        self.privileges = privileges;
        self
    }

    pub(crate) fn with_auth_queue(mut self, auth_queue: AuthQueue) -> Self {
        self.auth_queue = auth_queue;
        self
    }

    pub(crate) fn with_empty_account(mut self, service_id: ServiceId) -> Self {
        self.accounts
            .insert(service_id, MockAccountState::default());
        self
    }

    pub(crate) fn with_account(mut self, service_id: ServiceId, metadata: AccountMetadata) -> Self {
        self.accounts.insert(
            service_id,
            MockAccountState::new_with_account_metadata(metadata),
        );
        self
    }

    pub(crate) fn with_balance(mut self, service_id: ServiceId, balance: Balance) -> Self {
        let account = self
            .accounts
            .get_mut(&service_id)
            .expect("Service not found");
        account.metadata.balance = balance;
        self
    }

    pub(crate) fn with_supervisor_balance(
        mut self,
        service_id: ServiceId,
        supervisor_balance: Balance,
    ) -> Self {
        let account = self
            .accounts
            .get_mut(&service_id)
            .expect("Service not found");
        account.metadata.supervisor_balance = supervisor_balance;
        self
    }

    pub(crate) fn with_footprints(
        mut self,
        service_id: ServiceId,
        items_footprint: u32,
        octets_footprint: u64,
    ) -> Self {
        let account = self
            .accounts
            .get_mut(&service_id)
            .expect("Service not found");
        account.metadata.items_footprint = items_footprint;
        account.metadata.octets_footprint = octets_footprint;
        self
    }

    pub(crate) fn with_gratis_storage_offset(
        mut self,
        service_id: ServiceId,
        gratis_storage_offset: Balance,
    ) -> Self {
        let account = self
            .accounts
            .get_mut(&service_id)
            .expect("Service not found");
        account.metadata.gratis_storage_offset = gratis_storage_offset;
        self
    }

    pub(crate) fn with_storage_entry(
        mut self,
        service_id: ServiceId,
        key: StorageKey,
        entry: AccountStorageEntry,
    ) -> Self {
        self.accounts
            .get_mut(&service_id)
            .and_then(|account| account.storage.insert(key, entry));
        self
    }

    pub(crate) fn with_preimages_entry(
        mut self,
        service_id: ServiceId,
        key: PreimagesKey,
        entry: AccountPreimagesEntry,
    ) -> Self {
        self.accounts
            .get_mut(&service_id)
            .and_then(|account| account.preimages.insert(key, entry));
        self
    }

    pub(crate) fn with_historical_preimage(
        mut self,
        service_id: ServiceId,
        reference_timeslot_index: TimeslotIndex,
        preimage_hash: PreimagesKey,
        preimage: Vec<u8>,
    ) -> Self {
        self.historical_preimages.insert(
            (service_id, reference_timeslot_index, preimage_hash),
            preimage,
        );
        self
    }

    pub(crate) fn with_lookups_entry(
        mut self,
        service_id: ServiceId,
        key: LookupsKey,
        entry: AccountLookupsEntry,
    ) -> Self {
        self.accounts
            .get_mut(&service_id)
            .and_then(|account| account.lookups.insert(key, entry));
        self
    }
}

#[derive(Default)]
pub(crate) struct VMStateBuilder {
    pub regs: [RegValue; REGISTERS_COUNT],
    pub memory: Memory,
    pub pc: RegValue,
    pub gas_counter: SignedGas,
    mem_write_done: bool,
}

impl VMStateBuilder {
    pub(crate) fn builder() -> Self {
        Self {
            memory: Memory::new(MEMORY_SIZE, PAGE_SIZE),
            ..Default::default()
        }
    }

    pub(crate) fn with_reg(mut self, reg_idx: usize, reg_val: impl Into<RegValue>) -> Self {
        if reg_idx >= REGISTERS_COUNT {
            panic!("Register index out of bounds: {reg_idx:?}");
        }
        self.regs[reg_idx] = reg_val.into();
        self
    }

    pub(crate) fn with_pc(mut self, pc: RegValue) -> Self {
        self.pc = pc;
        self
    }

    pub(crate) fn with_gas_counter(mut self, gas_counter: SignedGas) -> Self {
        self.gas_counter = gas_counter;
        self
    }

    pub(crate) fn with_empty_mem(mut self) -> Self {
        self.mem_write_done = true;
        self
    }

    pub(crate) fn with_mem_data(
        mut self,
        start_address: impl Into<MemAddress>,
        bytes: &[u8],
    ) -> Result<Self, Box<dyn Error>> {
        let start_address = start_address.into();
        let range = start_address..start_address + bytes.len() as MemAddress;
        // Temporary write access for the data write
        self.memory
            .set_address_range_access(range.clone(), AccessType::ReadWrite)?;
        self.memory.write_bytes(start_address, bytes)?;
        self.memory
            .set_address_range_access(range, AccessType::Inaccessible)?;
        self.mem_write_done = true;
        Ok(self)
    }

    pub(crate) fn with_mem_readable_range(
        mut self,
        range: Range<MemAddress>,
    ) -> Result<Self, Box<dyn Error>> {
        if !self.mem_write_done {
            panic!("Mem data write should be done prior to setting access pattern")
        }
        self.memory
            .set_address_range_access(range, AccessType::ReadOnly)?;
        Ok(self)
    }

    pub(crate) fn with_mem_writable_range(
        mut self,
        range: Range<MemAddress>,
    ) -> Result<Self, Box<dyn Error>> {
        if !self.mem_write_done {
            panic!("Mem data write should be done prior to setting access pattern")
        }
        self.memory
            .set_address_range_access(range, AccessType::ReadWrite)?;
        Ok(self)
    }

    pub(crate) fn build(self) -> VMState {
        VMState {
            regs: self.regs,
            memory: self.memory,
            pc: self.pc,
            gas_counter: self.gas_counter,
            is_basic_block_gas_charged: false,
        }
    }
}

#[allow(non_camel_case_types)]
#[allow(clippy::large_enum_variant)]
pub(crate) enum InvocationContextBuilder {
    X_I(IsAuthorizedHostContext),
    X_R(RefineHostContext),
    X_A(AccumulateHostContextPair<MockStateManager>),
}

impl InvocationContextBuilder {
    pub(crate) fn refine_context_builder() -> Self {
        Self::X_R(RefineHostContext::default())
    }

    pub(crate) async fn accumulate_context_builder_default(
        state_provider: Arc<MockStateManager>,
        accumulate_host: ServiceId,
    ) -> Result<Self, Box<dyn Error>> {
        Self::accumulate_context_builder(
            state_provider,
            accumulate_host,
            EntropyHash::default(),
            TimeslotIndex::default(),
        )
        .await
    }

    pub(crate) async fn accumulate_context_builder(
        state_provider: Arc<MockStateManager>,
        accumulate_host: ServiceId,
        curr_entropy: EntropyHash,
        curr_timeslot_index: TimeslotIndex,
    ) -> Result<Self, Box<dyn Error>> {
        let partial_state = AccumulatePartialState::default();
        let context = AccumulateHostContext::new(
            state_provider.clone(),
            partial_state,
            BTreeSet::new(),
            accumulate_host,
            curr_entropy,
            curr_timeslot_index,
            AccumulateInvokeArgs::default(),
        )
        .await?;
        Ok(Self::X_A(AccumulateHostContextPair {
            x: Box::new(context.clone()),
            y: Box::new(context),
        }))
    }

    pub(crate) fn with_privileged_services(
        mut self,
        privileged_services: PrivilegedServices,
    ) -> Self {
        if let Self::X_A(ref mut context_pair) = self {
            context_pair.x.partial_state.manager_service = privileged_services.manager_service;
            context_pair.x.partial_state.assign_services =
                AssignServicesPartialState::new(privileged_services.assign_services);
            context_pair.x.partial_state.designate_service =
                OwnedPrivilegePartialState::new(privileged_services.designate_service);
            context_pair.x.partial_state.registrar_service =
                OwnedPrivilegePartialState::new(privileged_services.registrar_service);
            context_pair.x.partial_state.always_accumulate_services =
                privileged_services.always_accumulate_services;
        }
        self
    }

    pub(crate) fn with_auth_queue(mut self, auth_queue: AuthQueue) -> Self {
        if let Self::X_A(ref mut context_pair) = self {
            context_pair.x.partial_state.auth_queue = auth_queue;
        }
        self
    }

    pub(crate) fn with_assign_service(
        mut self,
        core_index: CoreIndex,
        assign_service: ServiceId,
    ) -> Self {
        if let Self::X_A(ref mut context_pair) = self {
            context_pair.x.partial_state.assign_services.last_confirmed[core_index as usize] =
                assign_service;
        }
        self
    }

    pub(crate) fn with_designate_service(mut self, designate_service: ServiceId) -> Self {
        if let Self::X_A(ref mut context_pair) = self {
            context_pair.x.partial_state.designate_service =
                OwnedPrivilegePartialState::new(designate_service);
        }
        self
    }

    pub(crate) fn with_manager_service(mut self, manager_service: ServiceId) -> Self {
        if let Self::X_A(ref mut context_pair) = self {
            context_pair.x.partial_state.manager_service = manager_service;
        }
        self
    }

    pub(crate) fn with_registrar_service(mut self, registrar_service: ServiceId) -> Self {
        if let Self::X_A(ref mut context_pair) = self {
            context_pair.x.partial_state.registrar_service =
                OwnedPrivilegePartialState::new(registrar_service);
        }
        self
    }

    pub(crate) fn with_next_new_service_id(mut self, service_id: ServiceId) -> Self {
        if let Self::X_A(ref mut context_pair) = self {
            context_pair.x.next_new_service_id = service_id;
        }
        self
    }

    pub(crate) fn with_preimage_provided(mut self, provided: (ServiceId, Octets)) -> Self {
        if let Self::X_A(ref mut context_pair) = self {
            context_pair.x.provided_preimages.insert(provided);
        }
        self
    }

    pub(crate) fn with_inner_pvm_instances(mut self, inner_pvms: Vec<InnerPVM>) -> Self {
        if let Self::X_R(ref mut context) = self {
            for inner_pvm in inner_pvms {
                context.add_pvm_instance(inner_pvm);
            }
        }
        self
    }

    pub(crate) fn with_program_modules(mut self, modules: Vec<ProgramModule>) -> Self {
        if let Self::X_R(ref mut context) = self {
            for module in modules {
                context.add_program_module(module);
            }
        }
        self
    }

    pub(crate) fn with_lookup_anchor_timeslot(
        mut self,
        lookup_anchor_timeslot: TimeslotIndex,
    ) -> Self {
        if let Self::X_R(ref mut context) = self {
            context.invoke_args.package.context.lookup_anchor_timeslot = lookup_anchor_timeslot;
        }
        self
    }

    pub(crate) fn build(self) -> InvocationContext<MockStateManager> {
        match self {
            Self::X_I(context) => InvocationContext::X_I(context),
            Self::X_R(context) => InvocationContext::X_R(context),
            Self::X_A(context) => InvocationContext::X_A(context),
        }
    }
}

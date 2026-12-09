use crate::{
    context::{
        partial_state::{AccountBalance, SandboxEntryAccessor, SandboxEntryStatus},
        InvocationContext,
    },
    host_functions::{
        accumulate::AccumulateHostFunction,
        host_function_gas_costs::*,
        test_utils::{
            InvocationContextBuilder, MockStateManager, VMStateBuilder, OFFSET_BEYOND_MEMORY,
        },
        HostCallResult, HostCallReturnCode,
    },
};
use fr_codec::prelude::*;
use fr_common::{
    utils::tracing::setup_tracing, AuthHash, Balance, ByteArray, ByteEncodable, CodeHash,
    CoreIndex, Hash32, Octets, ServiceId, SignedGas, TimeslotIndex, UnsignedGas, AUTH_QUEUE_SIZE,
    CORE_COUNT, HASH_SIZE, MAX_PREIMAGE_LENGTH, MAX_VALIDATOR_COUNT, MIN_BALANCE_PER_ITEM,
    MIN_BASIC_BALANCE, MIN_PUBLIC_SERVICE_ID, TRANSFER_MEMO_SIZE,
};
use fr_crypto::{
    hash,
    types::{Ed25519PubKey, ValidatorKey, ValidatorKeySet, ValidatorKeys},
    Blake2b256,
};
use fr_pvm_core::state::{state_change::HostCallVMStateChange, vm_state::VMState};
use fr_pvm_types::{
    common::{MemAddress, RegValue},
    constants::{INIT_ZONE_SIZE, PAGE_SIZE},
    exit_reason::ExitReason,
    invoke_args::{DeferredTransfer, TransferMemo},
};
use fr_state::types::{
    privileges::AssignServices, AccountLookupsEntry, AccountLookupsEntryExt,
    AccountLookupsEntryTimeslots, AccountMetadata, AccountPreimagesEntry, AlwaysAccumulateServices,
    AuthQueue, CoreAuthQueue, PrivilegedServices, StagingSet, Timeslot,
};
use std::{
    collections::{BTreeSet, HashMap},
    error::Error,
    ops::Range,
    sync::Arc,
};

/// Smallest preimage length that the preimage host calls reject with `HUH`, `2^32 − 2`.
const OUT_OF_RANGE_PREIMAGE_LENGTH: RegValue = MAX_PREIMAGE_LENGTH as RegValue + 1;

/// Asserts that the account's sandboxed metadata, preimages and lookups entries are all clean.
fn assert_account_sandbox_clean(
    context: &InvocationContext<MockStateManager>,
    service_id: ServiceId,
) {
    let x = context.get_accumulate_x().unwrap();
    // An account absent from the sandbox has not been touched.
    let Some(account_sandbox) = x.partial_state.accounts_sandbox.get(&service_id) else {
        return;
    };
    assert_eq!(
        account_sandbox.metadata.status(),
        &SandboxEntryStatus::Clean
    );
    assert!(account_sandbox
        .preimages
        .values()
        .all(|entry| entry.status() == &SandboxEntryStatus::Clean));
    assert!(account_sandbox
        .lookups
        .values()
        .all(|entry| entry.status() == &SandboxEntryStatus::Clean));
}

/// Cases of the service register `r7` for a host call by the accumulate host 1 that mutates a service.
/// Each has the register, the supervisor of service 2 and the expected return code.
fn mutated_service_cases() -> [(RegValue, ServiceId, HostCallReturnCode); 4] {
    [
        (2, 1, HostCallReturnCode::OK),
        // Service 2 is its own supervisor
        (2, 2, HostCallReturnCode::HUH),
        (3, 1, HostCallReturnCode::WHO),
        // Names no service
        ((1 << 32) + 2, 1, HostCallReturnCode::WHO),
    ]
}

/// Asserts that the modified services `w` of the accumulate context are exactly `service_ids`.
fn assert_modified_services(
    context: &InvocationContext<MockStateManager>,
    service_ids: &[ServiceId],
) {
    assert_eq!(
        context.get_accumulate_x().unwrap().modified_service_ids,
        BTreeSet::from_iter(service_ids.iter().copied())
    );
}

mod bless_tests {
    use super::*;

    /// Gas usage `g` of `bless` for the always-accumulate item count `r12`.
    fn gas(vm: &VMState) -> UnsignedGas {
        BLESS_BASE_GAS.saturating_add(BLESS_GAS_PER_ITEM.saturating_mul(vm.read_reg(12)))
    }
    use crate::{
        context::AccumulateHostContext,
        host_functions::accumulate::{BLESS_KEEP_CURRENT, BLESS_KEEP_CURRENT_ASSIGN_SERVICE},
    };

    /// Smallest register value that is not a service id, other than `BLESS_KEEP_CURRENT`.
    const INVALID_SERVICE_ID: RegValue = 1 << 32;

    /// Returns the current privileges of the partial state, including the changes of this invocation.
    fn current_privileges(x: &AccumulateHostContext<MockStateManager>) -> PrivilegedServices {
        let partial_state = &x.partial_state;
        PrivilegedServices {
            manager_service: partial_state.manager_service,
            assign_services: partial_state.assign_services.current(),
            designate_service: partial_state.designate_service.current(),
            registrar_service: partial_state.registrar_service.current(),
            always_accumulate_services: partial_state.always_accumulate_services.clone(),
        }
    }

    struct BlessTestFixture {
        accumulate_host: ServiceId,
        prev_manager: ServiceId,
        prev_designate: ServiceId,
        prev_registrar: ServiceId,
        prev_assign_services: AssignServices,
        prev_always_accumulate_services: AlwaysAccumulateServices,
        manager: RegValue,
        designate: RegValue,
        registrar: RegValue,
        assign_services: AssignServices,
        always_accumulate_services: AlwaysAccumulateServices,
        assign_offset: MemAddress,
        always_accumulate_offset: MemAddress,
    }

    impl Default for BlessTestFixture {
        fn default() -> Self {
            let prev_assign_services = AssignServices::try_from(
                (1000..1000 + CORE_COUNT as ServiceId).collect::<Vec<_>>(),
            )
            .unwrap();
            let prev_always_accumulate_services = AlwaysAccumulateServices::default();

            let assign_offset = (INIT_ZONE_SIZE + PAGE_SIZE) as MemAddress;
            let always_accumulate_offset = (INIT_ZONE_SIZE + 2 * PAGE_SIZE) as MemAddress;
            let assign_services =
                AssignServices::try_from((0..CORE_COUNT as ServiceId).collect::<Vec<_>>()).unwrap();
            let mut always_accumulate_services = AlwaysAccumulateServices::new();
            always_accumulate_services.insert(100, 1000);
            always_accumulate_services.insert(101, 2000);

            Self {
                accumulate_host: 5,
                prev_manager: 5,
                prev_designate: 20,
                prev_registrar: 30,
                prev_assign_services,
                prev_always_accumulate_services,
                manager: 110,
                designate: 120,
                registrar: 130,
                assign_services,
                always_accumulate_services,
                assign_offset,
                always_accumulate_offset,
            }
        }
    }

    impl BlessTestFixture {
        /// Builds a fixture whose `BLESS` arguments repeat the prior privileges, for `accumulate_host` to change some of them.
        fn keeping_prev_privileges(accumulate_host: ServiceId) -> Self {
            let fixture = Self::default();
            Self {
                accumulate_host,
                manager: fixture.prev_manager as RegValue,
                designate: fixture.prev_designate as RegValue,
                registrar: fixture.prev_registrar as RegValue,
                assign_services: fixture.prev_assign_services.clone(),
                always_accumulate_services: fixture.prev_always_accumulate_services.clone(),
                ..fixture
            }
        }

        fn mem_readable_range_assign(&self) -> Range<MemAddress> {
            self.assign_offset..self.assign_offset + (4 * CORE_COUNT) as MemAddress
        }

        fn mem_readable_range_always_accumulate(&self) -> Range<MemAddress> {
            self.always_accumulate_offset
                ..self.always_accumulate_offset
                    + (12 * self.always_accumulate_services.len()) as MemAddress
        }

        fn prepare_vm_builder(&self) -> Result<VMStateBuilder, Box<dyn Error>> {
            let mut assign_services_buf = Vec::with_capacity(4 * CORE_COUNT);
            for assign_service in &self.assign_services {
                assign_service.encode_to_fixed(&mut assign_services_buf, 4)?;
            }
            let mut always_accumulates_buf =
                Vec::with_capacity(12 * self.always_accumulate_services.len());
            for (service_id, gas) in &self.always_accumulate_services {
                service_id.encode_to_fixed(&mut always_accumulates_buf, 4)?;
                gas.encode_to_fixed(&mut always_accumulates_buf, 8)?;
            }

            VMStateBuilder::builder()
                .with_pc(0)
                .with_gas_counter(100_000)
                .with_reg(7, self.manager)
                .with_reg(8, self.assign_offset)
                .with_reg(9, self.designate)
                .with_reg(10, self.registrar)
                .with_reg(11, self.always_accumulate_offset)
                .with_reg(12, self.always_accumulate_services.len() as RegValue)
                .with_mem_data(self.assign_offset, assign_services_buf.as_slice())?
                .with_mem_data(
                    self.always_accumulate_offset,
                    always_accumulates_buf.as_slice(),
                )
        }

        /// Builds a VM whose `BLESS` registers all keep the current privileges, with no readable memory.
        /// The always-accumulate item count `n` is 0, since `bless` charges gas per item.
        fn keep_current_vm_builder() -> VMStateBuilder {
            VMStateBuilder::builder()
                .with_pc(0)
                .with_gas_counter(100_000)
                .with_reg(7, BLESS_KEEP_CURRENT)
                .with_reg(8, BLESS_KEEP_CURRENT)
                .with_reg(9, BLESS_KEEP_CURRENT)
                .with_reg(10, BLESS_KEEP_CURRENT)
                .with_reg(11, BLESS_KEEP_CURRENT)
                .with_reg(12, 0u64)
        }

        /// Builds a VM whose assign services and always-accumulate services are readable.
        fn prepare_vm(&self) -> Result<VMState, Box<dyn Error>> {
            Ok(self
                .prepare_vm_builder()?
                .with_mem_readable_range(self.mem_readable_range_assign())?
                .with_mem_readable_range(self.mem_readable_range_always_accumulate())?
                .build())
        }

        fn prepare_state_provider(&self) -> MockStateManager {
            MockStateManager::builder().with_empty_account(self.accumulate_host)
        }

        async fn prepare_invocation_context(
            &self,
            state_provider: Arc<MockStateManager>,
        ) -> Result<InvocationContext<MockStateManager>, Box<dyn Error>> {
            Ok(
                InvocationContextBuilder::accumulate_context_builder_default(
                    state_provider,
                    self.accumulate_host,
                )
                .await?
                .with_privileged_services(self.prev_privileges())
                .build(),
            )
        }

        fn prev_privileges(&self) -> PrivilegedServices {
            PrivilegedServices {
                manager_service: self.prev_manager,
                assign_services: self.prev_assign_services.clone(),
                designate_service: self.prev_designate,
                registrar_service: self.prev_registrar,
                always_accumulate_services: self.prev_always_accumulate_services.clone(),
            }
        }

        /// Invokes `BLESS` of the fixture's accumulate host on `vm`.
        async fn invoke_bless(
            &self,
            vm: &VMState,
        ) -> Result<(HostCallResult, InvocationContext<MockStateManager>), Box<dyn Error>> {
            let state_provider = Arc::new(self.prepare_state_provider());
            let mut context = self.prepare_invocation_context(state_provider).await?;
            let res = AccumulateHostFunction::<MockStateManager>::host_bless(vm, &mut context)?;
            Ok((res, context))
        }

        fn host_call_result_continue(
            vm: &VMState,
            return_code: HostCallReturnCode,
        ) -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Continue,
                vm_change: HostCallVMStateChange {
                    gas_charge: gas(vm),
                    r7_write: Some(return_code as RegValue),
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }

        fn host_call_result_panic(vm: &VMState) -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Panic,
                vm_change: HostCallVMStateChange {
                    gas_charge: gas(vm),
                    r7_write: None,
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }

        fn assert_privileges_blessed(&self, x: &AccumulateHostContext<MockStateManager>) {
            let partial_state = &x.partial_state;
            assert_eq!(partial_state.manager_service, self.manager as ServiceId);
            assert_eq!(
                partial_state.assign_services.change_by_manager,
                Some(self.assign_services.clone())
            );
            assert_eq!(
                partial_state.designate_service.change_by_manager,
                Some(self.designate as ServiceId)
            );
            assert_eq!(
                partial_state.registrar_service.change_by_manager,
                Some(self.registrar as ServiceId)
            );
            assert_eq!(
                partial_state.always_accumulate_services,
                self.always_accumulate_services
            );
        }

        fn assert_privileges_unchanged(&self, x: &AccumulateHostContext<MockStateManager>) {
            let partial_state = &x.partial_state;
            assert_eq!(partial_state.manager_service, self.prev_manager);
            assert!(partial_state.assign_services.change_by_manager.is_none());
            assert!(partial_state.assign_services.change_by_self.is_empty());
            assert!(partial_state.designate_service.change_by_manager.is_none());
            assert!(partial_state.designate_service.change_by_self.is_none());
            assert!(partial_state.registrar_service.change_by_manager.is_none());
            assert!(partial_state.registrar_service.change_by_self.is_none());
            assert_eq!(
                partial_state.always_accumulate_services,
                self.prev_always_accumulate_services
            );
        }
    }

    #[tokio::test]
    async fn test_bless_successful() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = BlessTestFixture::default();
        let vm = fixture.prepare_vm()?;

        let (res, context) = fixture.invoke_bless(&vm).await?;
        assert_eq!(
            res,
            BlessTestFixture::host_call_result_continue(&vm, HostCallReturnCode::OK)
        );
        fixture.assert_privileges_blessed(context.get_accumulate_x().unwrap());
        Ok(())
    }

    #[tokio::test]
    async fn test_bless_no_always_accumulate_services_at_offset_beyond_memory(
    ) -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = BlessTestFixture {
            always_accumulate_services: AlwaysAccumulateServices::new(),
            ..Default::default()
        };
        let vm = fixture
            .prepare_vm_builder()?
            .with_reg(11, OFFSET_BEYOND_MEMORY)
            .with_mem_readable_range(fixture.mem_readable_range_assign())?
            .build();

        let (res, context) = fixture.invoke_bless(&vm).await?;
        assert_eq!(
            res,
            BlessTestFixture::host_call_result_continue(&vm, HostCallReturnCode::OK)
        );
        fixture.assert_privileges_blessed(context.get_accumulate_x().unwrap());
        Ok(())
    }

    #[tokio::test]
    async fn test_bless_repeated_always_accumulate_service_returns_huh(
    ) -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = BlessTestFixture::default();
        // Two always-accumulate items of the same service id, within the readable range of two items
        let mut always_accumulates_buf = Vec::with_capacity(24);
        for gas in [1000u64, 2000] {
            100u32.encode_to_fixed(&mut always_accumulates_buf, 4)?;
            gas.encode_to_fixed(&mut always_accumulates_buf, 8)?;
        }
        let vm = fixture
            .prepare_vm_builder()?
            .with_reg(12, 2u64)
            .with_mem_data(
                fixture.always_accumulate_offset,
                always_accumulates_buf.as_slice(),
            )?
            .with_mem_readable_range(fixture.mem_readable_range_assign())?
            .with_mem_readable_range(fixture.mem_readable_range_always_accumulate())?
            .build();

        let (res, context) = fixture.invoke_bless(&vm).await?;
        assert_eq!(
            res,
            BlessTestFixture::host_call_result_continue(&vm, HostCallReturnCode::HUH)
        );
        fixture.assert_privileges_unchanged(context.get_accumulate_x().unwrap());
        Ok(())
    }

    #[tokio::test]
    async fn test_bless_keep_current_registers() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let default_fixture = BlessTestFixture::default();
        // Both the manager and a service other than the manager may keep all privileges
        for accumulate_host in [default_fixture.prev_manager, default_fixture.prev_designate] {
            let fixture = BlessTestFixture {
                accumulate_host,
                ..Default::default()
            };
            // The sentinels skip the memory reads, so no memory needs to be readable
            let vm = BlessTestFixture::keep_current_vm_builder().build();

            let (res, context) = fixture.invoke_bless(&vm).await?;
            assert_eq!(
                res,
                BlessTestFixture::host_call_result_continue(&vm, HostCallReturnCode::OK)
            );
            assert_eq!(
                current_privileges(context.get_accumulate_x().unwrap()),
                fixture.prev_privileges()
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_bless_keep_current_assign_service_entry() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let mut fixture = BlessTestFixture::default();
        fixture.assign_services[0] = BLESS_KEEP_CURRENT_ASSIGN_SERVICE;
        let vm = fixture.prepare_vm()?;

        let (res, context) = fixture.invoke_bless(&vm).await?;
        assert_eq!(
            res,
            BlessTestFixture::host_call_result_continue(&vm, HostCallReturnCode::OK)
        );
        let mut expected_assign_services = fixture.assign_services.clone();
        expected_assign_services[0] = fixture.prev_assign_services[0];
        assert_eq!(
            context
                .get_accumulate_x()
                .unwrap()
                .partial_state
                .assign_services
                .change_by_manager,
            Some(expected_assign_services)
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_bless_non_manager_hands_over_held_role() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let default_fixture = BlessTestFixture::default();
        let new_holder: ServiceId = 50;

        // The designate service hands its role over
        let fixture = BlessTestFixture {
            designate: new_holder as RegValue,
            ..BlessTestFixture::keeping_prev_privileges(default_fixture.prev_designate)
        };
        let vm = fixture.prepare_vm()?;
        let (res, context) = fixture.invoke_bless(&vm).await?;
        assert_eq!(
            res,
            BlessTestFixture::host_call_result_continue(&vm, HostCallReturnCode::OK)
        );
        let partial_state = &context.get_accumulate_x().unwrap().partial_state;
        assert_eq!(
            partial_state.designate_service.change_by_self,
            Some(new_holder)
        );
        assert!(partial_state.designate_service.change_by_manager.is_none());
        assert!(partial_state.registrar_service.change_by_self.is_none());

        // The registrar service hands its role over
        let fixture = BlessTestFixture {
            registrar: new_holder as RegValue,
            ..BlessTestFixture::keeping_prev_privileges(default_fixture.prev_registrar)
        };
        let vm = fixture.prepare_vm()?;
        let (res, context) = fixture.invoke_bless(&vm).await?;
        assert_eq!(
            res,
            BlessTestFixture::host_call_result_continue(&vm, HostCallReturnCode::OK)
        );
        let partial_state = &context.get_accumulate_x().unwrap().partial_state;
        assert_eq!(
            partial_state.registrar_service.change_by_self,
            Some(new_holder)
        );
        assert!(partial_state.registrar_service.change_by_manager.is_none());
        assert!(partial_state.designate_service.change_by_self.is_none());

        // The assign service of core 0 hands the core over
        let mut fixture =
            BlessTestFixture::keeping_prev_privileges(default_fixture.prev_assign_services[0]);
        fixture.assign_services[0] = new_holder;
        let vm = fixture.prepare_vm()?;
        let (res, context) = fixture.invoke_bless(&vm).await?;
        assert_eq!(
            res,
            BlessTestFixture::host_call_result_continue(&vm, HostCallReturnCode::OK)
        );
        let partial_state = &context.get_accumulate_x().unwrap().partial_state;
        assert_eq!(
            partial_state.assign_services.change_by_self,
            HashMap::from([(0, new_holder)])
        );
        assert!(partial_state.assign_services.change_by_manager.is_none());

        // Only the `BLESS` of the manager changes the manager and always-accumulate services
        assert_eq!(partial_state.manager_service, fixture.prev_manager);
        assert_eq!(
            partial_state.always_accumulate_services,
            fixture.prev_always_accumulate_services
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_bless_non_manager_hands_over_held_role_keeping_others(
    ) -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture =
            BlessTestFixture::keeping_prev_privileges(BlessTestFixture::default().prev_designate);
        let new_designate: ServiceId = 50;
        // The designate service names only the new designate service and keeps the rest with the sentinels
        let vm = BlessTestFixture::keep_current_vm_builder()
            .with_reg(9, new_designate)
            .build();

        let (res, context) = fixture.invoke_bless(&vm).await?;
        assert_eq!(
            res,
            BlessTestFixture::host_call_result_continue(&vm, HostCallReturnCode::OK)
        );
        let x = context.get_accumulate_x().unwrap();
        assert_eq!(
            current_privileges(x),
            PrivilegedServices {
                designate_service: new_designate,
                ..fixture.prev_privileges()
            }
        );
        assert_eq!(
            x.partial_state.designate_service.change_by_self,
            Some(new_designate)
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_bless_non_manager_keep_current_assign_service_entries(
    ) -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let default_fixture = BlessTestFixture::default();
        let new_assign_service: ServiceId = 50;
        // The assign service of core 0 hands the core over and keeps the other cores, which it does not hold
        let mut fixture =
            BlessTestFixture::keeping_prev_privileges(default_fixture.prev_assign_services[0]);
        for assign_service in fixture.assign_services.iter_mut() {
            *assign_service = BLESS_KEEP_CURRENT_ASSIGN_SERVICE;
        }
        fixture.assign_services[0] = new_assign_service;

        let vm = fixture.prepare_vm()?;

        let (res, context) = fixture.invoke_bless(&vm).await?;
        assert_eq!(
            res,
            BlessTestFixture::host_call_result_continue(&vm, HostCallReturnCode::OK)
        );
        let assign_services = &context
            .get_accumulate_x()
            .unwrap()
            .partial_state
            .assign_services;
        assert_eq!(
            assign_services.change_by_self,
            HashMap::from([(0, new_assign_service)])
        );
        let mut expected_assign_services = fixture.prev_assign_services.clone();
        expected_assign_services[0] = new_assign_service;
        assert_eq!(assign_services.current(), expected_assign_services);
        Ok(())
    }

    #[tokio::test]
    async fn test_bless_old_holder_after_hand_over() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture =
            BlessTestFixture::keeping_prev_privileges(BlessTestFixture::default().prev_designate);
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = fixture.prepare_invocation_context(state_provider).await?;

        let validator_count = 6;
        let validator_keys_offset = (INIT_ZONE_SIZE + PAGE_SIZE) as MemAddress;
        let mut validator_keys_data = Vec::new();
        for _ in 0..validator_count {
            ValidatorKey::default().encode_to(&mut validator_keys_data)?;
        }
        let designate_vm = VMStateBuilder::builder()
            .with_pc(0)
            .with_gas_counter(100_000)
            .with_reg(7, validator_keys_offset)
            .with_reg(8, validator_count as RegValue)
            .with_mem_data(validator_keys_offset, validator_keys_data.as_slice())?
            .with_mem_readable_range(
                validator_keys_offset
                    ..validator_keys_offset + validator_keys_data.len() as MemAddress,
            )?
            .build();
        let designate_gas = DESIGNATE_BASE_GAS + validator_count * DESIGNATE_GAS_PER_VALIDATOR;

        // The designate service designates before the hand-over
        let res = AccumulateHostFunction::<MockStateManager>::host_designate(
            &designate_vm,
            &mut context,
        )?;
        assert_eq!(
            res,
            HostCallResult::continue_with_return_code_and_gas(
                HostCallReturnCode::OK,
                designate_gas
            )
        );

        // The designate service hands its role over to service 50
        let hand_over_vm = BlessTestFixture::keep_current_vm_builder()
            .with_reg(9, 50u64)
            .build();
        let res =
            AccumulateHostFunction::<MockStateManager>::host_bless(&hand_over_vm, &mut context)?;
        assert_eq!(
            res,
            BlessTestFixture::host_call_result_continue(&hand_over_vm, HostCallReturnCode::OK)
        );

        // The old designate service can neither hand the role over again nor designate
        let hand_over_again_vm = BlessTestFixture::keep_current_vm_builder()
            .with_reg(9, 60u64)
            .build();
        let res = AccumulateHostFunction::<MockStateManager>::host_bless(
            &hand_over_again_vm,
            &mut context,
        )?;
        assert_eq!(
            res,
            BlessTestFixture::host_call_result_continue(
                &hand_over_again_vm,
                HostCallReturnCode::HUH
            )
        );
        let res = AccumulateHostFunction::<MockStateManager>::host_designate(
            &designate_vm,
            &mut context,
        )?;
        assert_eq!(
            res,
            HostCallResult::continue_with_return_code_and_gas(
                HostCallReturnCode::HUH,
                designate_gas
            )
        );
        assert_eq!(
            context
                .get_accumulate_x()
                .unwrap()
                .partial_state
                .designate_service
                .current(),
            50
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_bless_non_manager_changes_role_not_held() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let default_fixture = BlessTestFixture::default();
        let designate_holder = default_fixture.prev_designate;
        let new_service: ServiceId = 50;

        let mut changing_assign_service =
            BlessTestFixture::keeping_prev_privileges(designate_holder);
        changing_assign_service.assign_services[0] = new_service;
        let mut changing_always_accumulate_services =
            BlessTestFixture::keeping_prev_privileges(designate_holder);
        changing_always_accumulate_services
            .always_accumulate_services
            .insert(new_service, 1000);
        let fixtures = [
            BlessTestFixture {
                manager: new_service as RegValue,
                ..BlessTestFixture::keeping_prev_privileges(designate_holder)
            },
            BlessTestFixture {
                registrar: new_service as RegValue,
                ..BlessTestFixture::keeping_prev_privileges(designate_holder)
            },
            changing_assign_service,
            changing_always_accumulate_services,
        ];
        for fixture in fixtures {
            let vm = fixture.prepare_vm()?;
            let (res, context) = fixture.invoke_bless(&vm).await?;
            assert_eq!(
                res,
                BlessTestFixture::host_call_result_continue(&vm, HostCallReturnCode::HUH)
            );
            fixture.assert_privileges_unchanged(context.get_accumulate_x().unwrap());
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_bless_accumulate_host_without_privilege() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        // A service that holds no privilege cannot change any of them
        let fixture = BlessTestFixture {
            accumulate_host: 1,
            ..Default::default()
        };
        let vm = fixture.prepare_vm()?;
        let (res, context) = fixture.invoke_bless(&vm).await?;
        assert_eq!(
            res,
            BlessTestFixture::host_call_result_continue(&vm, HostCallReturnCode::HUH)
        );
        fixture.assert_privileges_unchanged(context.get_accumulate_x().unwrap());
        Ok(())
    }

    #[tokio::test]
    async fn test_bless_accumulate_host_not_manager_after_handover() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = BlessTestFixture::default();
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // The first `BLESS` hands over the manager role to `fixture.manager`
        let vm = fixture.prepare_vm()?;
        let res = AccumulateHostFunction::<MockStateManager>::host_bless(&vm, &mut context)?;
        assert_eq!(
            res,
            BlessTestFixture::host_call_result_continue(&vm, HostCallReturnCode::OK)
        );

        // The second `BLESS` cannot take the manager role back,
        // since it checks the manager of the partial state, not of the prior state
        let taking_back_manager = BlessTestFixture {
            manager: fixture.prev_manager as RegValue,
            ..Default::default()
        };
        let vm = taking_back_manager.prepare_vm()?;
        let res = AccumulateHostFunction::<MockStateManager>::host_bless(&vm, &mut context)?;
        assert_eq!(
            res,
            BlessTestFixture::host_call_result_continue(&vm, HostCallReturnCode::HUH)
        );
        fixture.assert_privileges_blessed(context.get_accumulate_x().unwrap());
        Ok(())
    }

    #[tokio::test]
    async fn test_bless_accumulate_host_not_manager_with_invalid_service_id(
    ) -> Result<(), Box<dyn Error>> {
        setup_tracing();
        // HUH takes precedence over WHO
        let fixture = BlessTestFixture {
            accumulate_host: 1,
            manager: INVALID_SERVICE_ID,
            ..Default::default()
        };
        let vm = fixture.prepare_vm()?;
        let (res, context) = fixture.invoke_bless(&vm).await?;
        assert_eq!(
            res,
            BlessTestFixture::host_call_result_continue(&vm, HostCallReturnCode::HUH)
        );
        fixture.assert_privileges_unchanged(context.get_accumulate_x().unwrap());
        Ok(())
    }

    #[tokio::test]
    async fn test_bless_invalid_service_id_manager() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = BlessTestFixture {
            manager: INVALID_SERVICE_ID,
            ..Default::default()
        };
        let vm = fixture.prepare_vm()?;
        let (res, context) = fixture.invoke_bless(&vm).await?;
        assert_eq!(
            res,
            BlessTestFixture::host_call_result_continue(&vm, HostCallReturnCode::WHO)
        );
        fixture.assert_privileges_unchanged(context.get_accumulate_x().unwrap());
        Ok(())
    }

    #[tokio::test]
    async fn test_bless_invalid_service_id_designate() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let default_fixture = BlessTestFixture::default();
        let fixtures = [
            BlessTestFixture {
                designate: INVALID_SERVICE_ID,
                ..Default::default()
            },
            // The designate service may hand its role over, so the invalid service id returns WHO
            BlessTestFixture {
                designate: INVALID_SERVICE_ID,
                ..BlessTestFixture::keeping_prev_privileges(default_fixture.prev_designate)
            },
        ];
        for fixture in fixtures {
            let vm = fixture.prepare_vm()?;
            let (res, context) = fixture.invoke_bless(&vm).await?;
            assert_eq!(
                res,
                BlessTestFixture::host_call_result_continue(&vm, HostCallReturnCode::WHO)
            );
            fixture.assert_privileges_unchanged(context.get_accumulate_x().unwrap());
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_bless_invalid_service_id_registrar() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = BlessTestFixture {
            registrar: INVALID_SERVICE_ID,
            ..Default::default()
        };
        let vm = fixture.prepare_vm()?;
        let (res, context) = fixture.invoke_bless(&vm).await?;
        assert_eq!(
            res,
            BlessTestFixture::host_call_result_continue(&vm, HostCallReturnCode::WHO)
        );
        fixture.assert_privileges_unchanged(context.get_accumulate_x().unwrap());
        Ok(())
    }

    #[tokio::test]
    async fn test_bless_mem_not_readable_assign_services() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        // A non-manager accumulate host shows that panic takes precedence over HUH
        let fixture = BlessTestFixture {
            accumulate_host: 1,
            ..Default::default()
        };
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_readable_range_always_accumulate())?
            .build();

        let (res, context) = fixture.invoke_bless(&vm).await?;
        assert_eq!(res, BlessTestFixture::host_call_result_panic(&vm));
        fixture.assert_privileges_unchanged(context.get_accumulate_x().unwrap());
        Ok(())
    }

    #[tokio::test]
    async fn test_bless_mem_not_readable_always_accumulate_services() -> Result<(), Box<dyn Error>>
    {
        setup_tracing();
        // A non-manager accumulate host shows that panic takes precedence over HUH
        let fixture = BlessTestFixture {
            accumulate_host: 1,
            ..Default::default()
        };
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_readable_range_assign())?
            .build();

        let (res, context) = fixture.invoke_bless(&vm).await?;
        assert_eq!(res, BlessTestFixture::host_call_result_panic(&vm));
        fixture.assert_privileges_unchanged(context.get_accumulate_x().unwrap());
        Ok(())
    }
}

mod assign_tests {
    use super::*;

    struct AssignTestFixture {
        accumulate_host: ServiceId,
        core_index: RegValue,
        auth_offset: MemAddress,
        prev_assign_service: ServiceId,
        new_assign_service: RegValue,
        prev_auth_queue: AuthQueue,
        new_core_auth_queue: CoreAuthQueue,
        updated_auth_queue: AuthQueue,
        mem_readable_range: Range<MemAddress>,
    }

    impl Default for AssignTestFixture {
        fn default() -> Self {
            // AuthQueue prior to `ASSIGN` host call
            let mut prev_auth_queue = AuthQueue::default();
            for i in 0..CORE_COUNT {
                for j in 0..AUTH_QUEUE_SIZE {
                    let mut val = (i * AUTH_QUEUE_SIZE + j).encode().unwrap();
                    val.resize(HASH_SIZE, 0);
                    prev_auth_queue.0[i][j] = AuthHash::from_slice(&val).unwrap();
                }
            }

            // New CoreAuthQueue assignment
            let core_index = 1;
            let new_core_auth_queue = CoreAuthQueue::try_from(vec![
                AuthHash::from_hex(
                    "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                )
                .unwrap();
                AUTH_QUEUE_SIZE
            ])
            .unwrap();

            // Updated AuthQueue after `ASSIGN` host call
            let mut updated_auth_queue = prev_auth_queue.clone();
            updated_auth_queue.0[core_index] = new_core_auth_queue.clone();

            let auth_offset = (INIT_ZONE_SIZE + PAGE_SIZE) as MemAddress;
            let mem_readable_range = auth_offset..auth_offset + 32 * AUTH_QUEUE_SIZE as MemAddress;

            Self {
                accumulate_host: 1,
                core_index: core_index as RegValue,
                auth_offset,
                prev_assign_service: 1,
                new_assign_service: 100,
                prev_auth_queue,
                new_core_auth_queue,
                updated_auth_queue,
                mem_readable_range,
            }
        }
    }

    impl AssignTestFixture {
        fn prepare_vm_builder(&self) -> Result<VMStateBuilder, Box<dyn Error>> {
            VMStateBuilder::builder()
                .with_pc(0)
                .with_gas_counter(100_000)
                .with_reg(7, self.core_index)
                .with_reg(8, self.auth_offset)
                .with_reg(9, self.new_assign_service)
                .with_mem_data(
                    self.auth_offset,
                    self.new_core_auth_queue.encode()?.as_slice(),
                )
        }

        fn prepare_state_provider(&self) -> MockStateManager {
            MockStateManager::builder().with_empty_account(self.accumulate_host)
        }

        async fn prepare_invocation_context(
            &self,
            state_provider: Arc<MockStateManager>,
            accumulate_host: Option<ServiceId>,
        ) -> Result<InvocationContext<MockStateManager>, Box<dyn Error>> {
            let accumulate_host = accumulate_host.unwrap_or(self.accumulate_host);
            Ok(
                InvocationContextBuilder::accumulate_context_builder_default(
                    state_provider,
                    accumulate_host,
                )
                .await?
                .with_auth_queue(self.prev_auth_queue.clone())
                .with_assign_service(self.core_index as CoreIndex, self.prev_assign_service)
                .build(),
            )
        }

        fn host_call_result_successful() -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Continue,
                vm_change: HostCallVMStateChange {
                    gas_charge: ASSIGN_GAS,
                    r7_write: Some(HostCallReturnCode::OK as RegValue),
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }

        fn host_call_result_panic() -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Panic,
                vm_change: HostCallVMStateChange {
                    gas_charge: ASSIGN_GAS,
                    r7_write: None,
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }

        fn host_call_result_core() -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Continue,
                vm_change: HostCallVMStateChange {
                    gas_charge: ASSIGN_GAS,
                    r7_write: Some(HostCallReturnCode::CORE as RegValue),
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }

        fn host_call_result_huh() -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Continue,
                vm_change: HostCallVMStateChange {
                    gas_charge: ASSIGN_GAS,
                    r7_write: Some(HostCallReturnCode::HUH as RegValue),
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }

        fn host_call_result_who() -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Continue,
                vm_change: HostCallVMStateChange {
                    gas_charge: ASSIGN_GAS,
                    r7_write: Some(HostCallReturnCode::WHO as RegValue),
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }
    }

    #[tokio::test]
    async fn test_assign_successful() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = AssignTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone(), None)
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_assign(&vm, &mut context)?;
        assert_eq!(res, AssignTestFixture::host_call_result_successful());

        // Check partial state after host-call
        let x = context.get_accumulate_x().unwrap();
        assert_eq!(x.partial_state.auth_queue, fixture.updated_auth_queue);
        assert!(x.partial_state.assign_services.change_by_manager.is_none());
        assert_eq!(
            x.partial_state
                .assign_services
                .change_by_self
                .get(&(fixture.core_index as CoreIndex)),
            Some(&(fixture.new_assign_service as ServiceId))
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_assign_mem_not_readable() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = AssignTestFixture::default();
        let vm = fixture.prepare_vm_builder()?.build();
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone(), None)
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_assign(&vm, &mut context)?;
        assert_eq!(res, AssignTestFixture::host_call_result_panic());

        // Check partial state after host-call
        // Partial state should remain unchanged
        let x = context.get_accumulate_x().unwrap();
        assert_eq!(x.partial_state.auth_queue, fixture.prev_auth_queue);
        assert_eq!(
            x.partial_state.assign_services.change_by_self,
            HashMap::new()
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_assign_invalid_core_index() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = AssignTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_reg(7, RegValue::MAX) // overwrite core index with invalid value
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone(), None)
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_assign(&vm, &mut context)?;
        assert_eq!(res, AssignTestFixture::host_call_result_core());

        // Check partial state after host-call
        // Partial state should remain unchanged
        let x = context.get_accumulate_x().unwrap();
        assert_eq!(x.partial_state.auth_queue, fixture.prev_auth_queue);
        assert_eq!(
            x.partial_state.assign_services.change_by_self,
            HashMap::new()
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_assign_accumulate_host_not_assigner() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let accumulate_host = 2;
        let fixture = AssignTestFixture {
            accumulate_host,
            ..Default::default()
        };
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone(), Some(accumulate_host))
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_assign(&vm, &mut context)?;
        assert_eq!(res, AssignTestFixture::host_call_result_huh());

        // Check partial state after host-call
        // Partial state should remain unchanged
        let x = context.get_accumulate_x().unwrap();
        assert_eq!(x.partial_state.auth_queue, fixture.prev_auth_queue);
        assert_eq!(
            x.partial_state.assign_services.change_by_self,
            HashMap::new()
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_assign_invalid_service_id() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = AssignTestFixture {
            new_assign_service: RegValue::MAX,
            ..Default::default()
        };
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone(), None)
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_assign(&vm, &mut context)?;
        assert_eq!(res, AssignTestFixture::host_call_result_who());

        // Check partial state after host-call
        // Partial state should remain unchanged
        let x = context.get_accumulate_x().unwrap();
        assert_eq!(x.partial_state.auth_queue, fixture.prev_auth_queue);
        assert_eq!(
            x.partial_state.assign_services.change_by_self,
            HashMap::new()
        );
        Ok(())
    }
}

mod designate_tests {
    use super::*;

    /// Gas usage `g` of `designate` for the validator count `r8`.
    fn gas(vm: &VMState) -> UnsignedGas {
        DESIGNATE_BASE_GAS
            .saturating_add(DESIGNATE_GAS_PER_VALIDATOR.saturating_mul(vm.read_reg(8)))
    }

    struct DesignateTestFixture {
        accumulate_host: ServiceId,
        prev_designator: ServiceId,
        validator_keys_offset: MemAddress,
        /// `z`, the number of validator keys in memory from `validator_keys_offset`
        validator_count: usize,
    }

    impl Default for DesignateTestFixture {
        fn default() -> Self {
            Self {
                accumulate_host: 1,
                prev_designator: 1,
                validator_keys_offset: (INIT_ZONE_SIZE + PAGE_SIZE) as MemAddress,
                validator_count: 6,
            }
        }
    }

    impl DesignateTestFixture {
        /// Returns `z` validator keys that differ in their Ed25519 key, so that their order is checked.
        fn validator_keys(&self) -> Vec<ValidatorKey> {
            (0..self.validator_count)
                .map(|i| ValidatorKey {
                    ed25519: Ed25519PubKey(ByteArray::new([i as u8; 32])),
                    ..Default::default()
                })
                .collect()
        }

        fn validator_keys_range(&self) -> Range<MemAddress> {
            self.validator_keys_offset
                ..self.validator_keys_offset + (336 * self.validator_count) as MemAddress
        }

        fn prepare_vm_builder(&self) -> Result<VMStateBuilder, Box<dyn Error>> {
            // `designate` reads the validator keys back to back, without a length prefix.
            let mut validator_keys_data = Vec::new();
            for validator_key in self.validator_keys() {
                validator_key.encode_to(&mut validator_keys_data)?;
            }
            VMStateBuilder::builder()
                .with_pc(0)
                // Covers the gas per validator of `MAX_VALIDATOR_COUNT` keys
                .with_gas_counter(1_000_000)
                .with_reg(7, self.validator_keys_offset)
                .with_reg(8, self.validator_count as RegValue)
                .with_mem_data(self.validator_keys_offset, validator_keys_data.as_slice())
        }

        fn prepare_readable_vm(&self) -> Result<VMState, Box<dyn Error>> {
            Ok(self
                .prepare_vm_builder()?
                .with_mem_readable_range(self.validator_keys_range())?
                .build())
        }

        /// Invokes `designate` with the fixture's designator and returns the result and the posterior staging set.
        async fn invoke_designate(
            &self,
            vm: &VMState,
        ) -> Result<(HostCallResult, Option<StagingSet>), Box<dyn Error>> {
            let state_provider =
                Arc::new(MockStateManager::builder().with_empty_account(self.accumulate_host));
            let mut context = InvocationContextBuilder::accumulate_context_builder_default(
                state_provider,
                self.accumulate_host,
            )
            .await?
            .with_designate_service(self.prev_designator)
            .build();
            let res = AccumulateHostFunction::<MockStateManager>::host_designate(vm, &mut context)?;
            let x = context.get_accumulate_x().unwrap();
            Ok((res, x.partial_state.new_staging_set.clone()))
        }

        fn host_call_result_successful(vm: &VMState) -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Continue,
                vm_change: HostCallVMStateChange {
                    gas_charge: gas(vm),
                    r7_write: Some(HostCallReturnCode::OK as RegValue),
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }

        fn host_call_result_panic(vm: &VMState) -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Panic,
                vm_change: HostCallVMStateChange {
                    gas_charge: gas(vm),
                    r7_write: None,
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }

        fn host_call_result_huh(vm: &VMState) -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Continue,
                vm_change: HostCallVMStateChange {
                    gas_charge: gas(vm),
                    r7_write: Some(HostCallReturnCode::HUH as RegValue),
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }
    }

    async fn assert_designate_successful(
        fixture: DesignateTestFixture,
    ) -> Result<(), Box<dyn Error>> {
        let vm = fixture.prepare_readable_vm()?;
        let (res, new_staging_set) = fixture.invoke_designate(&vm).await?;
        assert_eq!(res, DesignateTestFixture::host_call_result_successful(&vm));
        let expected_staging_set = StagingSet(ValidatorKeySet(ValidatorKeys::try_from(
            fixture.validator_keys(),
        )?));
        assert_eq!(new_staging_set, Some(expected_staging_set));
        Ok(())
    }

    async fn assert_designate_huh(fixture: DesignateTestFixture) -> Result<(), Box<dyn Error>> {
        let vm = fixture.prepare_readable_vm()?;
        let (res, new_staging_set) = fixture.invoke_designate(&vm).await?;
        assert_eq!(res, DesignateTestFixture::host_call_result_huh(&vm));
        assert_eq!(new_staging_set, None);
        Ok(())
    }

    #[tokio::test]
    async fn test_designate_min_validator_count() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        assert_designate_successful(DesignateTestFixture::default()).await
    }

    #[tokio::test]
    async fn test_designate_max_validator_count() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        assert_designate_successful(DesignateTestFixture {
            validator_count: MAX_VALIDATOR_COUNT,
            ..Default::default()
        })
        .await
    }

    #[tokio::test]
    async fn test_designate_validator_count_below_min() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        assert_designate_huh(DesignateTestFixture {
            validator_count: 3,
            ..Default::default()
        })
        .await
    }

    #[tokio::test]
    async fn test_designate_validator_count_not_multiple_of_3() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        assert_designate_huh(DesignateTestFixture {
            validator_count: 7,
            ..Default::default()
        })
        .await
    }

    #[tokio::test]
    async fn test_designate_validator_count_above_max() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        assert_designate_huh(DesignateTestFixture {
            validator_count: MAX_VALIDATOR_COUNT + 3,
            ..Default::default()
        })
        .await
    }

    #[tokio::test]
    async fn test_designate_zero_validators_at_offset_beyond_memory() -> Result<(), Box<dyn Error>>
    {
        setup_tracing();
        // The empty range of `z = 0` is readable even at an offset beyond memory.
        let fixture = DesignateTestFixture {
            validator_count: 0,
            ..Default::default()
        };
        let vm = fixture
            .prepare_vm_builder()?
            .with_reg(7, OFFSET_BEYOND_MEMORY)
            .build();
        let (res, new_staging_set) = fixture.invoke_designate(&vm).await?;
        assert_eq!(res, DesignateTestFixture::host_call_result_huh(&vm));
        assert_eq!(new_staging_set, None);
        Ok(())
    }

    #[tokio::test]
    async fn test_designate_accumulate_host_not_designator() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        assert_designate_huh(DesignateTestFixture {
            accumulate_host: 2,
            ..Default::default()
        })
        .await
    }

    #[tokio::test]
    async fn test_designate_mem_last_octet_not_readable() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        // The keys end one octet into a page that is not readable.
        let page_end = (INIT_ZONE_SIZE + 2 * PAGE_SIZE) as MemAddress;
        let fixture = DesignateTestFixture {
            validator_keys_offset: page_end + 1 - 336 * 6,
            ..Default::default()
        };
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.validator_keys_range().start..page_end)?
            .build();
        let (res, new_staging_set) = fixture.invoke_designate(&vm).await?;
        assert_eq!(res, DesignateTestFixture::host_call_result_panic(&vm));
        assert_eq!(new_staging_set, None);
        Ok(())
    }

    #[tokio::test]
    async fn test_designate_mem_not_readable_before_huh() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        // An unreadable range panics even when `z ∉ 𝕍` and the host is not the designator.
        let fixture = DesignateTestFixture {
            accumulate_host: 2,
            validator_count: 7,
            ..Default::default()
        };
        let vm = fixture.prepare_vm_builder()?.build();
        let (res, new_staging_set) = fixture.invoke_designate(&vm).await?;
        assert_eq!(res, DesignateTestFixture::host_call_result_panic(&vm));
        assert_eq!(new_staging_set, None);
        Ok(())
    }

    #[tokio::test]
    async fn test_designate_validator_count_overflow_runs_out_of_gas() -> Result<(), Box<dyn Error>>
    {
        setup_tracing();
        // The gas per validator of `z = 2^60` and `336z` both overflow the 64-bit range, so no gas counter covers the call
        let fixture = DesignateTestFixture {
            validator_count: 0,
            ..Default::default()
        };
        let vm = fixture
            .prepare_vm_builder()?
            .with_reg(8, 1u64 << 60)
            .build();
        let (res, new_staging_set) = fixture.invoke_designate(&vm).await?;
        let expected = HostCallResult {
            exit_reason: ExitReason::OutOfGas,
            vm_change: HostCallVMStateChange {
                gas_charge: vm.gas_counter as UnsignedGas,
                ..Default::default()
            },
        };
        assert_eq!(res, expected);
        assert_eq!(new_staging_set, None);
        Ok(())
    }
}

mod checkpoint_tests {
    use super::*;

    struct CheckpointTestFixture {
        accumulate_host: ServiceId,
        privileged_services: PrivilegedServices,
        prev_gas_remaining: SignedGas,
    }

    impl Default for CheckpointTestFixture {
        fn default() -> Self {
            Self {
                accumulate_host: 1,
                privileged_services: PrivilegedServices {
                    manager_service: 2,
                    assign_services: AssignServices::try_from(
                        (10..10 + CORE_COUNT as ServiceId).collect::<Vec<_>>(),
                    )
                    .unwrap(),
                    designate_service: 3,
                    registrar_service: 4,
                    always_accumulate_services: AlwaysAccumulateServices::from_iter([
                        (100, 1000),
                        (101, 2000),
                    ]),
                },
                prev_gas_remaining: 100_000,
            }
        }
    }

    impl CheckpointTestFixture {
        fn prepare_vm_builder(&self) -> Result<VMStateBuilder, Box<dyn Error>> {
            Ok(VMStateBuilder::builder()
                .with_pc(0)
                .with_gas_counter(self.prev_gas_remaining))
        }

        fn prepare_state_provider(&self) -> MockStateManager {
            MockStateManager::builder().with_empty_account(self.accumulate_host)
        }

        async fn prepare_invocation_context(
            &self,
            state_provider: Arc<MockStateManager>,
        ) -> Result<InvocationContext<MockStateManager>, Box<dyn Error>> {
            Ok(
                InvocationContextBuilder::accumulate_context_builder_default(
                    state_provider,
                    self.accumulate_host,
                )
                .await?
                .with_privileged_services(PrivilegedServices {
                    manager_service: self.privileged_services.manager_service,
                    assign_services: self.privileged_services.assign_services.clone(),
                    designate_service: self.privileged_services.designate_service,
                    registrar_service: self.privileged_services.registrar_service,
                    always_accumulate_services: self
                        .privileged_services
                        .always_accumulate_services
                        .clone(),
                })
                .build(),
            )
        }

        fn host_call_result_successful(self) -> HostCallResult {
            let gas_charge = CHECKPOINT_GAS;
            HostCallResult {
                exit_reason: ExitReason::Continue,
                vm_change: HostCallVMStateChange {
                    gas_charge,
                    r7_write: Some((self.prev_gas_remaining - gas_charge as SignedGas) as RegValue),
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }
    }

    #[tokio::test]
    async fn test_checkpoint_successful() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = CheckpointTestFixture::default();
        let vm = fixture.prepare_vm_builder()?.build();
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        context
            .get_mut_accumulate_x()
            .unwrap()
            .modified_service_ids
            .insert(fixture.accumulate_host);

        // Compare accumulate context X & Y before host-call
        let x = context.get_accumulate_x().unwrap();
        let y = context.get_accumulate_y().unwrap();
        assert_ne!(
            x.partial_state.manager_service,
            y.partial_state.manager_service
        );
        assert_ne!(
            x.partial_state.assign_services,
            y.partial_state.assign_services
        );
        assert_ne!(
            x.partial_state.designate_service,
            y.partial_state.designate_service
        );
        assert_ne!(
            x.partial_state.registrar_service,
            y.partial_state.registrar_service
        );
        assert_ne!(
            x.partial_state.always_accumulate_services,
            y.partial_state.always_accumulate_services
        );
        assert_ne!(x.modified_service_ids, y.modified_service_ids);

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_checkpoint(&vm, &mut context)?;
        assert_eq!(res, fixture.host_call_result_successful());

        // Compare accumulate context X & Y after host-call
        let x = context.get_accumulate_x().unwrap();
        let y = context.get_accumulate_y().unwrap();
        assert_eq!(
            x.partial_state.manager_service,
            y.partial_state.manager_service
        );
        assert_eq!(
            x.partial_state.assign_services,
            y.partial_state.assign_services
        );
        assert_eq!(
            x.partial_state.designate_service,
            y.partial_state.designate_service
        );
        assert_eq!(
            x.partial_state.registrar_service,
            y.partial_state.registrar_service
        );
        assert_eq!(
            x.partial_state.always_accumulate_services,
            y.partial_state.always_accumulate_services
        );
        assert_eq!(x.modified_service_ids, y.modified_service_ids);
        Ok(())
    }
}

mod new_tests {
    use super::*;

    const ACCUMULATE_HOST: ServiceId = 1;
    const ACCUMULATE_HOST_CREATED_AT: TimeslotIndex = 5;
    const JUNIOR: ServiceId = 2;
    /// A supervisor other than the accumulate host
    const OTHER_SUPERVISOR: ServiceId = 6;
    const CURR_TIMESLOT_INDEX: TimeslotIndex = 10;
    const PREV_NEXT_NEW_SERVICE_ID: ServiceId = MIN_PUBLIC_SERVICE_ID;
    /// The next new service id after one use of `PREV_NEXT_NEW_SERVICE_ID`
    const ROTATED_NEXT_NEW_SERVICE_ID: ServiceId = MIN_PUBLIC_SERVICE_ID + 42;
    const PARAMS_OFFSET: MemAddress = (INIT_ZONE_SIZE + PAGE_SIZE) as MemAddress;

    struct NewTestFixture {
        funding_service_reg: RegValue,
        funding_service: ServiceId,
        funding_service_supervisor: ServiceId,
        /// Regular and supervisor balances of the funding service
        funding_service_balances: (Balance, Balance),
        manager_service: ServiceId,
        registrar_service: ServiceId,
        /// Registrar that the prior one handed its role to in the same invocation
        new_registrar_service: Option<ServiceId>,
        desired_service_id_reg: RegValue,
        balance_flags: RegValue,
        params_offset: MemAddress,
        params_readable_range: Range<MemAddress>,
        code_hash: CodeHash,
        code_length: u32,
        gas_limit_accumulate: UnsignedGas,
        gas_limit_on_transfer: UnsignedGas,
        gratis_storage_offset: Balance,
    }

    impl Default for NewTestFixture {
        fn default() -> Self {
            Self {
                funding_service_reg: RegValue::MAX,
                funding_service: ACCUMULATE_HOST,
                funding_service_supervisor: OTHER_SUPERVISOR,
                funding_service_balances: (10_000_000, 20_000_000),
                manager_service: 3,
                registrar_service: 4,
                new_registrar_service: None,
                desired_service_id_reg: 200,
                balance_flags: 0,
                params_offset: PARAMS_OFFSET,
                params_readable_range: PARAMS_OFFSET..PARAMS_OFFSET + 60,
                code_hash: CodeHash::from_hex("0x123").unwrap(),
                code_length: 30_000,
                gas_limit_accumulate: 100,
                gas_limit_on_transfer: 200,
                gratis_storage_offset: 0,
            }
        }
    }

    /// Host-call result and partial state after a `new`.
    struct NewOutcome {
        result: HostCallResult,
        /// Regular and supervisor balances of the funding service
        funding_service_balances: (Balance, Balance),
        context: InvocationContext<MockStateManager>,
        state_provider: Arc<MockStateManager>,
    }

    impl NewTestFixture {
        /// Fixture of a `new` funded by the service `JUNIOR` with the given supervisor.
        fn funded_by_junior(supervisor: ServiceId) -> Self {
            Self {
                funding_service_reg: JUNIOR.into(),
                funding_service: JUNIOR,
                funding_service_supervisor: supervisor,
                ..Default::default()
            }
        }

        /// Parameters that `new` reads from the memory.
        fn params(&self) -> Vec<u8> {
            let mut params = self.code_hash.to_vec();
            params.extend(self.code_length.to_le_bytes());
            params.extend(self.gas_limit_accumulate.to_le_bytes());
            params.extend(self.gas_limit_on_transfer.to_le_bytes());
            params.extend(self.gratis_storage_offset.to_le_bytes());
            params
        }

        /// Threshold balance `a_t` of the new account.
        fn new_account_threshold_balance(&self) -> Balance {
            AccountMetadata::get_initial_threshold_balance(
                self.code_length,
                self.gratis_storage_offset,
            )
        }

        async fn new_account(&self) -> Result<NewOutcome, Box<dyn Error>> {
            let vm = VMStateBuilder::builder()
                .with_pc(0)
                .with_gas_counter(100_000)
                .with_reg(7, self.funding_service_reg)
                .with_reg(8, self.desired_service_id_reg)
                .with_reg(9, self.balance_flags)
                .with_reg(10, self.params_offset)
                .with_mem_data(self.params_offset, &self.params())?
                .with_mem_readable_range(self.params_readable_range.clone())?
                .build();
            let (balance, supervisor_balance) = self.funding_service_balances;
            let created_at_of = |service_id| match service_id {
                ACCUMULATE_HOST => ACCUMULATE_HOST_CREATED_AT,
                _ => 0,
            };
            let accumulate_host_account = AccountMetadata {
                created_at: created_at_of(ACCUMULATE_HOST),
                ..Default::default()
            };
            let funding_account = AccountMetadata {
                supervisor_service_id: self.funding_service_supervisor,
                supervisor_created_at: created_at_of(self.funding_service_supervisor),
                balance,
                supervisor_balance,
                created_at: created_at_of(self.funding_service),
                ..Default::default()
            };
            let state_provider = Arc::new(
                MockStateManager::builder()
                    .with_account(ACCUMULATE_HOST, accumulate_host_account)
                    .with_empty_account(OTHER_SUPERVISOR)
                    .with_account(self.funding_service, funding_account),
            );
            let mut context = InvocationContextBuilder::accumulate_context_builder_default(
                state_provider.clone(),
                ACCUMULATE_HOST,
            )
            .await?
            .with_next_new_service_id(PREV_NEXT_NEW_SERVICE_ID)
            .with_manager_service(self.manager_service)
            .with_registrar_service(self.registrar_service)
            .build();
            context
                .get_mut_accumulate_x()
                .unwrap()
                .partial_state
                .registrar_service
                .change_by_self = self.new_registrar_service;

            let result = AccumulateHostFunction::<MockStateManager>::host_new(
                &vm,
                state_provider.clone(),
                &mut context,
                CURR_TIMESLOT_INDEX,
            )
            .await?;

            let funding_account = context
                .get_mut_accumulate_x()
                .unwrap()
                .partial_state
                .accounts_sandbox
                .get_account_metadata(state_provider.clone(), self.funding_service)
                .await?
                .expect("Funding service must exist in the partial state");
            Ok(NewOutcome {
                result,
                funding_service_balances: (
                    funding_account.balance,
                    funding_account.supervisor_balance,
                ),
                context,
                state_provider,
            })
        }

        /// Asserts that `new` gives the `expected_result` and changes nothing.
        async fn assert_rejected_with(
            &self,
            expected_result: HostCallResult,
        ) -> Result<(), Box<dyn Error>> {
            let outcome = self.new_account().await?;
            assert_eq!(outcome.result, expected_result);
            assert_eq!(
                outcome.funding_service_balances,
                self.funding_service_balances
            );
            assert_modified_services(&outcome.context, &[]);
            let x = outcome.context.get_accumulate_x().unwrap();
            assert_eq!(x.next_new_service_id, PREV_NEXT_NEW_SERVICE_ID);
            assert!(
                !x.partial_state
                    .accounts_sandbox
                    .account_exists_anywhere(outcome.state_provider, PREV_NEXT_NEW_SERVICE_ID)
                    .await?
            );
            Ok(())
        }

        async fn assert_rejected(
            &self,
            return_code: HostCallReturnCode,
        ) -> Result<(), Box<dyn Error>> {
            self.assert_rejected_with(HostCallResult::continue_with_return_code_and_gas(
                return_code,
                NEW_GAS,
            ))
            .await
        }

        async fn assert_panics(&self) -> Result<(), Box<dyn Error>> {
            self.assert_rejected_with(HostCallResult::panic_with_gas(NEW_GAS))
                .await
        }

        /// Asserts that `new` creates the account of the fixture under `new_service_id`, and leaves `next_new_service_id` for the next one.
        async fn assert_creates(
            &self,
            new_service_id: ServiceId,
            next_new_service_id: ServiceId,
        ) -> Result<(), Box<dyn Error>> {
            let mut outcome = self.new_account().await?;
            assert_eq!(
                outcome.result,
                HostCallResult::continue_with_vm_change(HostCallVMStateChange {
                    gas_charge: NEW_GAS,
                    r7_write: Some(new_service_id.into()),
                    ..Default::default()
                })
            );

            let threshold_balance = self.new_account_threshold_balance();
            let (balance, supervisor_balance) = self.funding_service_balances;
            let expected_funding_service_balances = match self.balance_flags {
                0 | 2 => (balance - threshold_balance, supervisor_balance),
                _ => (balance, supervisor_balance - threshold_balance),
            };
            assert_eq!(
                outcome.funding_service_balances,
                expected_funding_service_balances
            );
            // The new account itself is not a modified service
            assert_modified_services(&outcome.context, &[self.funding_service]);

            let x = outcome.context.get_mut_accumulate_x().unwrap();
            assert_eq!(x.next_new_service_id, next_new_service_id);
            let new_account = x
                .partial_state
                .accounts_sandbox
                .get_account_metadata(outcome.state_provider.clone(), new_service_id)
                .await?;
            let (new_balance, new_supervisor_balance) = match self.balance_flags {
                0 | 1 => (threshold_balance, 0),
                _ => (0, threshold_balance),
            };
            assert_eq!(
                new_account,
                Some(&AccountMetadata {
                    code_hash: self.code_hash.clone(),
                    supervisor_service_id: ACCUMULATE_HOST,
                    supervisor_created_at: ACCUMULATE_HOST_CREATED_AT,
                    balance: new_balance,
                    supervisor_balance: new_supervisor_balance,
                    gas_limit_accumulate: self.gas_limit_accumulate,
                    gas_limit_on_transfer: self.gas_limit_on_transfer,
                    octets_footprint: 81 + u64::from(self.code_length),
                    gratis_storage_offset: self.gratis_storage_offset,
                    items_footprint: 2,
                    created_at: CURR_TIMESLOT_INDEX,
                    last_accumulate_at: 0,
                    parent_service_id: ACCUMULATE_HOST,
                    ..Default::default()
                })
            );
            let code_lookups_key = (self.code_hash.clone(), self.code_length);
            assert_eq!(
                x.partial_state
                    .accounts_sandbox
                    .get_account_lookups_entry(
                        outcome.state_provider,
                        new_service_id,
                        &code_lookups_key,
                    )
                    .await?,
                Some(AccountLookupsEntryExt::from_entry(
                    code_lookups_key,
                    AccountLookupsEntry::default(),
                ))
            );
            Ok(())
        }

        async fn assert_creates_regular_account(&self) -> Result<(), Box<dyn Error>> {
            self.assert_creates(PREV_NEXT_NEW_SERVICE_ID, ROTATED_NEXT_NEW_SERVICE_ID)
                .await
        }
    }

    #[tokio::test]
    async fn test_new_by_balance_flags() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        for balance_flags in 0..=3 {
            NewTestFixture {
                balance_flags,
                ..NewTestFixture::funded_by_junior(ACCUMULATE_HOST)
            }
            .assert_creates_regular_account()
            .await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_new_by_registrar() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture_of = |desired_service_id_reg| NewTestFixture {
            registrar_service: ACCUMULATE_HOST,
            desired_service_id_reg,
            ..Default::default()
        };
        fixture_of(MIN_PUBLIC_SERVICE_ID as RegValue - 1)
            .assert_creates(MIN_PUBLIC_SERVICE_ID - 1, PREV_NEXT_NEW_SERVICE_ID)
            .await?;
        // The desired id is not below `S`, so it is not used
        for desired_service_id_reg in [MIN_PUBLIC_SERVICE_ID as RegValue, (1 << 32) + 200] {
            fixture_of(desired_service_id_reg)
                .assert_creates_regular_account()
                .await?;
        }
        // Service 4 is the registrar
        NewTestFixture::default()
            .assert_creates_regular_account()
            .await?;
        // The accumulate host is no longer the registrar
        NewTestFixture {
            registrar_service: ACCUMULATE_HOST,
            new_registrar_service: Some(4),
            ..Default::default()
        }
        .assert_creates_regular_account()
        .await
    }

    #[tokio::test]
    async fn test_new_small_service_id_already_taken() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture_with_balances = |funding_service_balances| NewTestFixture {
            registrar_service: ACCUMULATE_HOST,
            desired_service_id_reg: OTHER_SUPERVISOR.into(),
            funding_service_balances,
            ..Default::default()
        };
        fixture_with_balances((10_000_000, 0))
            .assert_rejected(HostCallReturnCode::FULL)
            .await?;
        // `CASH` precedes `FULL`
        fixture_with_balances((0, 0))
            .assert_rejected(HostCallReturnCode::CASH)
            .await
    }

    #[tokio::test]
    async fn test_new_mem_last_octet_not_readable() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        // The parameters end one octet into a page that is not readable
        let page_end = PARAMS_OFFSET + PAGE_SIZE as MemAddress;
        let params_offset = page_end + 1 - 60;
        NewTestFixture {
            params_offset,
            params_readable_range: params_offset..page_end,
            // `WHO` follows the panic
            funding_service_reg: 7,
            ..Default::default()
        }
        .assert_panics()
        .await
    }

    #[tokio::test]
    async fn test_new_code_preimage_length() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture_of = |code_length| NewTestFixture {
            code_length,
            funding_service_balances: (Balance::MAX, 0),
            ..Default::default()
        };
        fixture_of(MAX_PREIMAGE_LENGTH)
            .assert_creates_regular_account()
            .await?;
        for code_length in [MAX_PREIMAGE_LENGTH + 1, u32::MAX] {
            NewTestFixture {
                // `WHO` follows this `HUH`
                funding_service_reg: 7,
                ..fixture_of(code_length)
            }
            .assert_rejected(HostCallReturnCode::HUH)
            .await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_new_funding_service_not_found() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        // No service has the id 7, and `2^32 + 1` names no service even though service 1 exists
        for funding_service_reg in [7, (1 << 32) + 1] {
            NewTestFixture {
                funding_service_reg,
                // `HUH` of the balance flags follows `WHO`
                balance_flags: 4,
                ..Default::default()
            }
            .assert_rejected(HostCallReturnCode::WHO)
            .await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_new_funding_service_privilege() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        // Whether `new` is allowed for the balance flags 0 to 3
        for (funding_service_reg, funding_service, supervisor, allowed_by_flags) in [
            // Funded by the accumulate host under another supervisor
            (
                RegValue::MAX,
                ACCUMULATE_HOST,
                OTHER_SUPERVISOR,
                [true, false, true, false],
            ),
            // Funded by the accumulate host under itself
            (RegValue::MAX, ACCUMULATE_HOST, ACCUMULATE_HOST, [true; 4]),
            // Funded by a service under another supervisor
            (JUNIOR.into(), JUNIOR, OTHER_SUPERVISOR, [false; 4]),
        ] {
            for (balance_flags, is_allowed) in (0..).zip(allowed_by_flags) {
                let fixture = NewTestFixture {
                    funding_service_reg,
                    funding_service,
                    funding_service_supervisor: supervisor,
                    balance_flags,
                    ..Default::default()
                };
                if is_allowed {
                    fixture.assert_creates_regular_account().await?;
                } else {
                    // `CASH` follows `HUH`
                    NewTestFixture {
                        funding_service_balances: (0, 0),
                        ..fixture
                    }
                    .assert_rejected(HostCallReturnCode::HUH)
                    .await?;
                }
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_new_balance_flags_out_of_range_returns_huh() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        for balance_flags in [4, RegValue::MAX] {
            NewTestFixture {
                balance_flags,
                ..NewTestFixture::funded_by_junior(ACCUMULATE_HOST)
            }
            .assert_rejected(HostCallReturnCode::HUH)
            .await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_new_gratis_storage_by_manager_only() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture_of = |manager_service| NewTestFixture {
            manager_service,
            gratis_storage_offset: 1_000,
            ..Default::default()
        };
        fixture_of(ACCUMULATE_HOST)
            .assert_creates_regular_account()
            .await?;
        fixture_of(OTHER_SUPERVISOR)
            .assert_rejected(HostCallReturnCode::HUH)
            .await
    }

    #[tokio::test]
    async fn test_new_insufficient_balance() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        // The threshold balance of the funding service is `B_S`
        let required = NewTestFixture::default().new_account_threshold_balance();
        for (balance_flags, sufficient_balances, insufficient_balances) in [
            // Bounded by the debited balance
            (0, (required, MIN_BASIC_BALANCE), (required - 1, 1_000)),
            (3, (MIN_BASIC_BALANCE, required), (1_000, required - 1)),
            // Bounded by the threshold balance of the sum
            (
                0,
                (required + MIN_BASIC_BALANCE, 0),
                (required + MIN_BASIC_BALANCE - 1, 0),
            ),
            (
                1,
                (40, required + MIN_BASIC_BALANCE - 40),
                (39, required + MIN_BASIC_BALANCE - 40),
            ),
        ] {
            let fixture_of = |funding_service_balances| NewTestFixture {
                balance_flags,
                funding_service_balances,
                ..NewTestFixture::funded_by_junior(ACCUMULATE_HOST)
            };
            fixture_of(sufficient_balances)
                .assert_creates_regular_account()
                .await?;
            fixture_of(insufficient_balances)
                .assert_rejected(HostCallReturnCode::CASH)
                .await?;
        }
        Ok(())
    }
}

mod upgrade_tests {
    use super::*;

    struct UpgradeTestFixture {
        accumulate_host: ServiceId,
        service_id_reg: RegValue,
        upgraded_service: ServiceId,
        upgraded_service_supervisor: ServiceId,
        code_hash_offset: MemAddress,
        gas_limit_accumulate: RegValue,
        gas_limit_on_transfer: RegValue,
        code_hash: CodeHash,
        prev_gas_limit_accumulate: RegValue,
        prev_gas_limit_on_transfer: RegValue,
        prev_code_hash: CodeHash,
        mem_readable_range: Range<MemAddress>,
    }

    impl Default for UpgradeTestFixture {
        fn default() -> Self {
            let code_hash_offset = (INIT_ZONE_SIZE + PAGE_SIZE) as MemAddress;
            let mem_readable_range = code_hash_offset..code_hash_offset + HASH_SIZE as MemAddress;
            Self {
                accumulate_host: 1,
                service_id_reg: RegValue::MAX,
                upgraded_service: 1,
                upgraded_service_supervisor: 5,
                code_hash_offset,
                gas_limit_accumulate: 200,
                gas_limit_on_transfer: 100,
                code_hash: CodeHash::from_hex("0x123").unwrap(),
                prev_gas_limit_accumulate: 2,
                prev_gas_limit_on_transfer: 1,
                prev_code_hash: CodeHash::from_hex("0x1").unwrap(),
                mem_readable_range,
            }
        }
    }

    impl UpgradeTestFixture {
        fn prepare_vm_builder(&self) -> Result<VMStateBuilder, Box<dyn Error>> {
            VMStateBuilder::builder()
                .with_pc(0)
                .with_gas_counter(100_000)
                .with_reg(7, self.service_id_reg)
                .with_reg(8, self.code_hash_offset)
                .with_reg(9, self.gas_limit_accumulate)
                .with_reg(10, self.gas_limit_on_transfer)
                .with_mem_data(self.code_hash_offset, self.code_hash.as_slice())
        }

        fn prepare_state_provider(&self) -> MockStateManager {
            MockStateManager::builder()
                .with_empty_account(self.accumulate_host)
                .with_empty_account(self.upgraded_service_supervisor)
                .with_account(
                    self.upgraded_service,
                    AccountMetadata {
                        code_hash: self.prev_code_hash.clone(),
                        supervisor_service_id: self.upgraded_service_supervisor,
                        gas_limit_accumulate: self.prev_gas_limit_accumulate,
                        gas_limit_on_transfer: self.prev_gas_limit_on_transfer,
                        ..Default::default()
                    },
                )
        }

        async fn prepare_invocation_context(
            &self,
            state_provider: Arc<MockStateManager>,
        ) -> Result<InvocationContext<MockStateManager>, Box<dyn Error>> {
            Ok(
                InvocationContextBuilder::accumulate_context_builder_default(
                    state_provider,
                    self.accumulate_host,
                )
                .await?
                .build(),
            )
        }

        fn host_call_result_successful() -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Continue,
                vm_change: HostCallVMStateChange {
                    gas_charge: UPGRADE_GAS,
                    r7_write: Some(HostCallReturnCode::OK as RegValue),
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }

        fn host_call_result_panic() -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Panic,
                vm_change: HostCallVMStateChange {
                    gas_charge: UPGRADE_GAS,
                    r7_write: None,
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }
    }

    #[tokio::test]
    async fn test_upgrade_successful() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = UpgradeTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_upgrade(
            &vm,
            state_provider.clone(),
            &mut context,
        )
        .await?;
        assert_eq!(res, UpgradeTestFixture::host_call_result_successful());

        // Check partial state after host-call
        let x = context.get_mut_accumulate_x().unwrap();
        let accumulate_host_upgraded = x
            .partial_state
            .accounts_sandbox
            .get_account_metadata(state_provider, fixture.accumulate_host)
            .await?
            .expect("Accumulate host must exist in the partial state");

        assert_eq!(accumulate_host_upgraded.code_hash, fixture.code_hash);
        assert_eq!(
            accumulate_host_upgraded.gas_limit_accumulate,
            fixture.gas_limit_accumulate
        );
        assert_eq!(
            accumulate_host_upgraded.gas_limit_on_transfer,
            fixture.gas_limit_on_transfer
        );
        assert_modified_services(&context, &[fixture.accumulate_host]);
        Ok(())
    }

    #[tokio::test]
    async fn test_upgrade_named_service() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        for (service_id_reg, upgraded_service_supervisor, expected_return_code) in
            mutated_service_cases()
        {
            let fixture = UpgradeTestFixture {
                service_id_reg,
                upgraded_service: 2,
                upgraded_service_supervisor,
                ..Default::default()
            };
            let vm = fixture
                .prepare_vm_builder()?
                .with_mem_readable_range(fixture.mem_readable_range.clone())?
                .build();
            let state_provider = Arc::new(fixture.prepare_state_provider());
            let mut context = fixture
                .prepare_invocation_context(state_provider.clone())
                .await?;

            let res = AccumulateHostFunction::<MockStateManager>::host_upgrade(
                &vm,
                state_provider.clone(),
                &mut context,
            )
            .await?;

            let is_upgraded = matches!(expected_return_code, HostCallReturnCode::OK);
            assert_eq!(
                res,
                HostCallResult::continue_with_return_code_and_gas(
                    expected_return_code,
                    UPGRADE_GAS
                )
            );
            let modified_services = if is_upgraded { &[2][..] } else { &[] };
            assert_modified_services(&context, modified_services);
            let x = context.get_mut_accumulate_x().unwrap();
            let code_hash = x
                .partial_state
                .accounts_sandbox
                .get_account_metadata(state_provider, fixture.upgraded_service)
                .await?
                .map(|metadata| metadata.code_hash.clone());
            let expected_code_hash = if is_upgraded {
                fixture.code_hash
            } else {
                fixture.prev_code_hash
            };
            assert_eq!(code_hash, Some(expected_code_hash));
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_upgrade_service_not_found_mem_not_readable_panics() -> Result<(), Box<dyn Error>>
    {
        setup_tracing();
        let fixture = UpgradeTestFixture {
            service_id_reg: 3,
            ..Default::default()
        };
        let vm = fixture.prepare_vm_builder()?.build();
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        let res = AccumulateHostFunction::<MockStateManager>::host_upgrade(
            &vm,
            state_provider,
            &mut context,
        )
        .await?;
        assert_eq!(res, UpgradeTestFixture::host_call_result_panic());
        Ok(())
    }

    #[tokio::test]
    async fn test_upgrade_mem_not_readable() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = UpgradeTestFixture::default();
        let vm = fixture.prepare_vm_builder()?.build();
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_upgrade(
            &vm,
            state_provider.clone(),
            &mut context,
        )
        .await?;
        assert_eq!(res, UpgradeTestFixture::host_call_result_panic());

        // Accumulate host account should remain unchanged
        let x = context.get_mut_accumulate_x().unwrap();
        let accumulate_host = x
            .partial_state
            .accounts_sandbox
            .get_account_metadata(state_provider, fixture.accumulate_host)
            .await?
            .expect("Accumulate host must exist in the partial state");

        assert_eq!(accumulate_host.code_hash, fixture.prev_code_hash);
        assert_eq!(
            accumulate_host.gas_limit_accumulate,
            fixture.prev_gas_limit_accumulate
        );
        assert_eq!(
            accumulate_host.gas_limit_on_transfer,
            fixture.prev_gas_limit_on_transfer
        );
        Ok(())
    }
}

mod transfer_tests {
    use super::*;

    const ACCUMULATE_HOST: ServiceId = 1;
    /// A supervisor other than the accumulate host
    const OTHER_SUPERVISOR: ServiceId = 5;

    struct TransferTestFixture {
        source_reg: RegValue,
        source: ServiceId,
        source_supervisor: ServiceId,
        source_balances: (Balance, Balance),
        destination_reg: RegValue,
        destination: ServiceId,
        destination_supervisor: ServiceId,
        destination_balances: (Balance, Balance),
        balance_flags: RegValue,
        amount: Balance,
        gas_limit: UnsignedGas,
        /// Transfers immediately, i.e. without a memo, if true
        is_immediate: bool,
        is_memo_readable: bool,
        memo: TransferMemo,
    }

    impl Default for TransferTestFixture {
        fn default() -> Self {
            Self {
                source_reg: RegValue::MAX,
                source: ACCUMULATE_HOST,
                source_supervisor: OTHER_SUPERVISOR,
                source_balances: (1_000_000, 2_000_000),
                destination_reg: 3,
                destination: 3,
                destination_supervisor: OTHER_SUPERVISOR,
                destination_balances: (300, 400),
                balance_flags: 0,
                amount: 50_000,
                gas_limit: 100,
                is_immediate: false,
                is_memo_readable: true,
                memo: TransferMemo::from_hex("0x616263").unwrap(),
            }
        }
    }

    /// Host-call result and partial state after a transfer. Balances are pairs of the regular and supervisor balances.
    struct TransferOutcome {
        result: HostCallResult,
        source_balances: (Balance, Balance),
        destination_balances: (Balance, Balance),
        deferred_transfers: Vec<DeferredTransfer>,
        context: InvocationContext<MockStateManager>,
    }

    impl TransferTestFixture {
        /// Fixture of a transfer from service 2 to service 3, both with the given supervisors.
        fn between_services(
            source_supervisor: ServiceId,
            destination_supervisor: ServiceId,
        ) -> Self {
            Self {
                source_reg: 2,
                source: 2,
                source_supervisor,
                destination_supervisor,
                ..Default::default()
            }
        }

        async fn transfer(&self) -> Result<TransferOutcome, Box<dyn Error>> {
            let memo_offset = (INIT_ZONE_SIZE + PAGE_SIZE) as MemAddress;
            let memo_offset_reg = if self.is_immediate { 0 } else { memo_offset };
            let mut vm_builder = VMStateBuilder::builder()
                .with_pc(0)
                .with_gas_counter(100_000)
                .with_reg(7, self.source_reg)
                .with_reg(8, self.destination_reg)
                .with_reg(9, self.balance_flags)
                .with_reg(10, self.amount)
                .with_reg(11, self.gas_limit)
                .with_reg(12, memo_offset_reg)
                .with_mem_data(memo_offset, self.memo.as_slice())?;
            if self.is_memo_readable {
                vm_builder = vm_builder.with_mem_readable_range(
                    memo_offset..memo_offset + TRANSFER_MEMO_SIZE as MemAddress,
                )?;
            }
            let vm = vm_builder.build();
            let account_of =
                |supervisor_service_id, (balance, supervisor_balance)| AccountMetadata {
                    supervisor_service_id,
                    balance,
                    supervisor_balance,
                    gas_limit_on_transfer: 100,
                    ..Default::default()
                };
            let state_provider = Arc::new(
                MockStateManager::builder()
                    .with_empty_account(ACCUMULATE_HOST)
                    .with_empty_account(OTHER_SUPERVISOR)
                    .with_account(
                        self.destination,
                        account_of(self.destination_supervisor, self.destination_balances),
                    )
                    .with_account(
                        self.source,
                        account_of(self.source_supervisor, self.source_balances),
                    ),
            );
            let mut context = InvocationContextBuilder::accumulate_context_builder_default(
                state_provider.clone(),
                ACCUMULATE_HOST,
            )
            .await?
            .build();

            let result = AccumulateHostFunction::<MockStateManager>::host_transfer(
                &vm,
                state_provider.clone(),
                &mut context,
            )
            .await?;

            let x = context.get_mut_accumulate_x().unwrap();
            let mut balances = Vec::new();
            for service_id in [self.source, self.destination] {
                let metadata = x
                    .partial_state
                    .accounts_sandbox
                    .get_account_metadata(state_provider.clone(), service_id)
                    .await?
                    .expect("Service must exist in the partial state");
                balances.push((metadata.balance, metadata.supervisor_balance));
            }
            Ok(TransferOutcome {
                result,
                source_balances: balances[0],
                destination_balances: balances[1],
                deferred_transfers: x.deferred_transfers.clone(),
                context,
            })
        }

        /// Balances of the source after a debit of `amount`.
        fn debited_source_balances(&self) -> (Balance, Balance) {
            let (balance, supervisor_balance) = self.source_balances;
            match self.balance_flags {
                0 | 2 => (balance - self.amount, supervisor_balance),
                _ => (balance, supervisor_balance - self.amount),
            }
        }

        /// Balances of the destination after an immediate credit of `amount`.
        fn credited_destination_balances(&self) -> (Balance, Balance) {
            let (balance, supervisor_balance) = self.destination_balances;
            match self.balance_flags {
                0 | 1 => (balance + self.amount, supervisor_balance),
                _ => (balance, supervisor_balance + self.amount),
            }
        }

        /// Asserts that the transfer gives `return_code` and changes nothing.
        async fn assert_rejected(
            &self,
            return_code: HostCallReturnCode,
        ) -> Result<(), Box<dyn Error>> {
            let outcome = self.transfer().await?;
            assert_eq!(
                outcome.result,
                HostCallResult::continue_with_return_code_and_gas(return_code, TRANSFER_BASE_GAS)
            );
            self.assert_unchanged(&outcome);
            Ok(())
        }

        fn assert_unchanged(&self, outcome: &TransferOutcome) {
            assert_eq!(outcome.source_balances, self.source_balances);
            assert_eq!(outcome.destination_balances, self.destination_balances);
            assert!(outcome.deferred_transfers.is_empty());
            assert_modified_services(&outcome.context, &[]);
        }

        async fn assert_ok(&self) -> Result<TransferOutcome, Box<dyn Error>> {
            let outcome = self.transfer().await?;
            let gas = if self.is_immediate {
                TRANSFER_BASE_GAS
            } else {
                TRANSFER_BASE_GAS + self.gas_limit
            };
            assert_eq!(
                outcome.result,
                HostCallResult::continue_with_return_code_and_gas(HostCallReturnCode::OK, gas)
            );
            Ok(outcome)
        }
    }

    #[tokio::test]
    async fn test_transfer_deferred_by_balance_flags() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        for balance_flags in 0..=3 {
            let fixture = TransferTestFixture {
                balance_flags,
                ..TransferTestFixture::between_services(ACCUMULATE_HOST, OTHER_SUPERVISOR)
            };
            let outcome = fixture.assert_ok().await?;
            assert_eq!(outcome.source_balances, fixture.debited_source_balances());
            assert_eq!(outcome.destination_balances, fixture.destination_balances);
            assert_eq!(
                outcome.deferred_transfers,
                vec![DeferredTransfer {
                    from: fixture.source,
                    to: fixture.destination,
                    credits_supervisor_balance: [2, 3].contains(&balance_flags),
                    amount: fixture.amount,
                    memo: fixture.memo.clone(),
                    gas_limit: fixture.gas_limit,
                }]
            );
            assert_modified_services(&outcome.context, &[fixture.source]);
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_transfer_immediate_by_balance_flags() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        for balance_flags in 0..=3 {
            let fixture = TransferTestFixture {
                balance_flags,
                is_immediate: true,
                // Below the minimum of the destination, which holds only for a deferred transfer
                gas_limit: 0,
                ..TransferTestFixture::between_services(ACCUMULATE_HOST, ACCUMULATE_HOST)
            };
            let outcome = fixture.assert_ok().await?;
            assert_eq!(outcome.source_balances, fixture.debited_source_balances());
            assert_eq!(
                outcome.destination_balances,
                fixture.credited_destination_balances()
            );
            assert!(outcome.deferred_transfers.is_empty());
            assert_modified_services(&outcome.context, &[fixture.source, fixture.destination]);
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_transfer_zero_amount_modifies_services() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        for (is_immediate, modified_services) in [(false, &[2][..]), (true, &[2, 3])] {
            let fixture = TransferTestFixture {
                amount: 0,
                is_immediate,
                ..TransferTestFixture::between_services(ACCUMULATE_HOST, ACCUMULATE_HOST)
            };
            let outcome = fixture.assert_ok().await?;
            assert_modified_services(&outcome.context, modified_services);
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_transfer_source_privilege() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        // Whether the transfer is allowed for the balance flags 0 to 3
        for (fixture, allowed_by_flags) in [
            // From the accumulate host under another supervisor
            (TransferTestFixture::default(), [true, false, true, false]),
            // From the accumulate host under itself
            (
                TransferTestFixture {
                    source_supervisor: ACCUMULATE_HOST,
                    ..Default::default()
                },
                [true; 4],
            ),
            // From a service under another supervisor
            (
                TransferTestFixture::between_services(OTHER_SUPERVISOR, OTHER_SUPERVISOR),
                [false; 4],
            ),
        ] {
            for (balance_flags, is_allowed) in (0..).zip(allowed_by_flags) {
                let fixture = TransferTestFixture {
                    balance_flags,
                    memo: fixture.memo.clone(),
                    ..fixture
                };
                if is_allowed {
                    fixture.assert_ok().await?;
                } else {
                    fixture.assert_rejected(HostCallReturnCode::HUH).await?;
                }
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_transfer_immediate_destination_privilege() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        // To a service under another supervisor
        TransferTestFixture {
            is_immediate: true,
            ..Default::default()
        }
        .assert_rejected(HostCallReturnCode::HUH)
        .await?;

        // To the accumulate host under another supervisor
        let fixture = TransferTestFixture {
            is_immediate: true,
            destination_reg: RegValue::MAX,
            destination: ACCUMULATE_HOST,
            ..TransferTestFixture::between_services(ACCUMULATE_HOST, OTHER_SUPERVISOR)
        };
        let outcome = fixture.assert_ok().await?;
        assert_eq!(
            outcome.destination_balances,
            fixture.credited_destination_balances()
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_transfer_immediate_within_one_service() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        // The sum of the balances stays at the threshold balance `B_S`
        let source_balances = (MIN_BASIC_BALANCE - 40, 40);
        for (balance_flags, expected_balances) in [
            (0, None),
            (1, Some((MIN_BASIC_BALANCE - 10, 10))),
            (2, Some((MIN_BASIC_BALANCE - 70, 70))),
            (3, None),
        ] {
            let fixture = TransferTestFixture {
                source_supervisor: ACCUMULATE_HOST,
                source_balances,
                destination_reg: RegValue::MAX,
                destination: ACCUMULATE_HOST,
                destination_balances: source_balances,
                balance_flags,
                amount: 30,
                is_immediate: true,
                ..Default::default()
            };
            match expected_balances {
                Some(expected_balances) => {
                    let outcome = fixture.assert_ok().await?;
                    assert_eq!(outcome.source_balances, expected_balances);
                    assert_modified_services(&outcome.context, &[ACCUMULATE_HOST]);
                }
                None => fixture.assert_rejected(HostCallReturnCode::HUH).await?,
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_transfer_immediate_credit_saturates() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = TransferTestFixture {
            destination_balances: (Balance::MAX - 10, 0),
            is_immediate: true,
            ..TransferTestFixture::between_services(ACCUMULATE_HOST, ACCUMULATE_HOST)
        };
        let outcome = fixture.assert_ok().await?;
        assert_eq!(outcome.destination_balances, (Balance::MAX, 0));
        Ok(())
    }

    #[tokio::test]
    async fn test_transfer_balance_flags_out_of_range_returns_huh() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        for balance_flags in [4, RegValue::MAX] {
            TransferTestFixture {
                balance_flags,
                ..TransferTestFixture::between_services(ACCUMULATE_HOST, OTHER_SUPERVISOR)
            }
            .assert_rejected(HostCallReturnCode::HUH)
            .await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_transfer_mem_not_readable_panics() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = TransferTestFixture {
            is_memo_readable: false,
            // `WHO` follows the panic
            destination_reg: 4,
            ..Default::default()
        };
        let outcome = fixture.transfer().await?;
        assert_eq!(
            outcome.result,
            HostCallResult::panic_with_gas(TRANSFER_BASE_GAS)
        );
        fixture.assert_unchanged(&outcome);
        Ok(())
    }

    #[tokio::test]
    async fn test_transfer_service_not_found() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        // No service has the id 4, and `2^32 + 3` names no service even though service 3 exists
        for service_id_reg in [4, (1 << 32) + 3] {
            for (source_reg, destination_reg) in [(service_id_reg, 3), (3, service_id_reg)] {
                TransferTestFixture {
                    source_reg,
                    destination_reg,
                    // `HUH` follows `WHO`
                    balance_flags: 4,
                    ..Default::default()
                }
                .assert_rejected(HostCallReturnCode::WHO)
                .await?;
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_transfer_low_gas_limit() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = TransferTestFixture {
            gas_limit: 99,
            // `CASH` follows `LOW`
            source_balances: (0, 0),
            ..Default::default()
        };
        fixture.assert_rejected(HostCallReturnCode::LOW).await?;
        // `HUH` precedes `LOW`
        TransferTestFixture {
            balance_flags: 1,
            ..fixture
        }
        .assert_rejected(HostCallReturnCode::HUH)
        .await
    }

    #[tokio::test]
    async fn test_transfer_insufficient_balance() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        // The threshold balance is `B_S` (100)
        for (balance_flags, source_balances, max_amount) in [
            // Bounded by the debited balance
            (0, (50, 1_000), 50),
            (1, (1_000, 50), 50),
            // Bounded by the threshold balance of the sum
            (0, (150, 0), 50),
            (0, (140, 20), 60),
            (1, (60, 90), 50),
            (3, (0, 150), 50),
        ] {
            let fixture_of = |amount| TransferTestFixture {
                source_balances,
                balance_flags,
                amount,
                ..TransferTestFixture::between_services(ACCUMULATE_HOST, OTHER_SUPERVISOR)
            };
            fixture_of(max_amount).assert_ok().await?;
            fixture_of(max_amount + 1)
                .assert_rejected(HostCallReturnCode::CASH)
                .await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_transfer_gas_limit_above_remaining_gas() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = TransferTestFixture {
            gas_limit: 100_000,
            ..Default::default()
        };
        let outcome = fixture.transfer().await?;
        assert_eq!(outcome.result, HostCallResult::out_of_gas_with_gas(100_000));
        fixture.assert_unchanged(&outcome);
        Ok(())
    }
}

mod eject_tests {
    use super::*;

    const ACCUMULATE_HOST: ServiceId = 1;
    const CURR_TIMESLOT_INDEX: TimeslotIndex = 20_000;

    struct EjectTestFixture {
        ejected_service_reg: RegValue,
        ejected_service: ServiceId,
        ejected_account: AccountMetadata,
    }

    impl Default for EjectTestFixture {
        fn default() -> Self {
            Self {
                ejected_service_reg: 2,
                ejected_service: 2,
                ejected_account: AccountMetadata {
                    supervisor_service_id: ACCUMULATE_HOST,
                    balance: 150,
                    supervisor_balance: 60,
                    created_at: CURR_TIMESLOT_INDEX - 1,
                    ..Default::default()
                },
            }
        }
    }

    impl EjectTestFixture {
        /// Fixture with a change to the account of the ejected service, which is ejectable otherwise.
        fn with_ejected_account(change: impl FnOnce(&mut AccountMetadata)) -> Self {
            let mut fixture = Self::default();
            change(&mut fixture.ejected_account);
            fixture
        }

        fn prepare_state_provider(&self) -> MockStateManager {
            MockStateManager::builder()
                .with_account(
                    ACCUMULATE_HOST,
                    AccountMetadata {
                        balance: 100,
                        supervisor_balance: 7,
                        ..Default::default()
                    },
                )
                .with_account(self.ejected_service, self.ejected_account.clone())
        }

        async fn eject(
            &self,
            state_provider: Arc<MockStateManager>,
            context: &mut InvocationContext<MockStateManager>,
        ) -> Result<HostCallResult, Box<dyn Error>> {
            let vm = VMStateBuilder::builder()
                .with_pc(0)
                .with_gas_counter(100_000)
                .with_reg(7, self.ejected_service_reg)
                .build();
            Ok(AccumulateHostFunction::<MockStateManager>::host_eject(
                &vm,
                state_provider,
                context,
                CURR_TIMESLOT_INDEX,
            )
            .await?)
        }

        /// Asserts that `eject` gives `return_code` and changes nothing.
        async fn assert_rejected(
            &self,
            return_code: HostCallReturnCode,
        ) -> Result<(), Box<dyn Error>> {
            let state_provider = Arc::new(self.prepare_state_provider());
            let mut context = prepare_invocation_context(state_provider.clone()).await?;

            let res = self.eject(state_provider, &mut context).await?;

            assert_eq!(
                res,
                HostCallResult::continue_with_return_code_and_gas(return_code, EJECT_GAS)
            );
            assert_modified_services(&context, &[]);
            for service_id in [ACCUMULATE_HOST, self.ejected_service] {
                assert_account_sandbox_clean(&context, service_id);
            }
            Ok(())
        }
    }

    async fn prepare_invocation_context(
        state_provider: Arc<MockStateManager>,
    ) -> Result<InvocationContext<MockStateManager>, Box<dyn Error>> {
        Ok(
            InvocationContextBuilder::accumulate_context_builder_default(
                state_provider,
                ACCUMULATE_HOST,
            )
            .await?
            .build(),
        )
    }

    /// Modifies the ejected service 2 without a change of its account, by an immediate transfer of 0.
    async fn transfer_nothing_to_ejected_service(
        state_provider: Arc<MockStateManager>,
        context: &mut InvocationContext<MockStateManager>,
    ) -> Result<(), Box<dyn Error>> {
        let vm = VMStateBuilder::builder()
            .with_gas_counter(100_000)
            .with_reg(7, RegValue::MAX)
            .with_reg(8, 2u64)
            .build();
        let res =
            AccumulateHostFunction::<MockStateManager>::host_transfer(&vm, state_provider, context)
                .await?;
        assert_eq!(
            res,
            HostCallResult::continue_with_return_code_and_gas(
                HostCallReturnCode::OK,
                TRANSFER_BASE_GAS
            )
        );
        Ok(())
    }

    /// Prepares the VM state of a `new` funded by the accumulate host, whose parameters in the memory are all 0.
    fn new_with_zero_params_vm(
        desired_service_id_reg: RegValue,
    ) -> Result<VMState, Box<dyn Error>> {
        let params_offset = (INIT_ZONE_SIZE + PAGE_SIZE) as MemAddress;
        Ok(VMStateBuilder::builder()
            .with_gas_counter(100_000)
            .with_reg(7, RegValue::MAX)
            .with_reg(8, desired_service_id_reg)
            .with_reg(10, params_offset)
            .with_empty_mem()
            .with_mem_readable_range(params_offset..params_offset + 60)?
            .build())
    }

    /// Asserts that the partial state holds the removal of `service_id`, which the state commit applies.
    fn assert_removed(context: &InvocationContext<MockStateManager>, service_id: ServiceId) {
        let status = context
            .get_accumulate_x()
            .unwrap()
            .partial_state
            .accounts_sandbox
            .get(&service_id)
            .map(|sandbox| sandbox.metadata.status());
        assert_eq!(status, Some(&SandboxEntryStatus::Removed));
    }

    /// Returns the regular and supervisor balances of the accumulate host.
    async fn accumulate_host_balances(
        state_provider: Arc<MockStateManager>,
        context: &mut InvocationContext<MockStateManager>,
    ) -> Result<(Balance, Balance), Box<dyn Error>> {
        let x = context.get_mut_accumulate_x().unwrap();
        let metadata = x.get_accumulator_metadata(state_provider).await?;
        Ok((metadata.balance, metadata.supervisor_balance))
    }

    #[tokio::test]
    async fn test_eject_successful() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = EjectTestFixture::default();
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = prepare_invocation_context(state_provider.clone()).await?;

        let res = fixture.eject(state_provider.clone(), &mut context).await?;
        assert_eq!(
            res,
            HostCallResult::continue_with_return_code_and_gas(HostCallReturnCode::OK, EJECT_GAS)
        );

        // Both balances of the ejected service are paid out to the regular balance
        assert_eq!(
            accumulate_host_balances(state_provider.clone(), &mut context).await?,
            (100 + 150 + 60, 7)
        );
        assert_modified_services(&context, &[fixture.ejected_service, ACCUMULATE_HOST]);
        assert_removed(&context, fixture.ejected_service);

        // The ejected service no longer exists
        let res = fixture.eject(state_provider, &mut context).await?;
        assert_eq!(
            res,
            HostCallResult::continue_with_return_code_and_gas(HostCallReturnCode::WHO, EJECT_GAS)
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_eject_service_modified_in_same_invocation() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = EjectTestFixture::default();
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = prepare_invocation_context(state_provider.clone()).await?;

        transfer_nothing_to_ejected_service(state_provider.clone(), &mut context).await?;
        fixture.eject(state_provider.clone(), &mut context).await?;

        assert_removed(&context, fixture.ejected_service);
        assert_eq!(
            accumulate_host_balances(state_provider, &mut context).await?,
            (100 + 150 + 60, 7)
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_eject_service_modified_in_earlier_round() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = EjectTestFixture::default();
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = prepare_invocation_context(state_provider.clone()).await?;
        // The ejected service receives a deferred transfer in an earlier round of the block
        context
            .get_mut_accumulate_x()
            .unwrap()
            .partial_state
            .saturating_add_account_balance(
                state_provider.clone(),
                fixture.ejected_service,
                AccountBalance::Regular,
                5,
            )
            .await?;

        fixture.eject(state_provider.clone(), &mut context).await?;

        assert_removed(&context, fixture.ejected_service);
        assert_eq!(
            accumulate_host_balances(state_provider, &mut context).await?,
            (100 + 155 + 60, 7)
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_eject_zombie_after_forget() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        // The only item of the ejected service is an expired request, for a preimage that its state still holds
        let preimage_hash = Hash32::from_hex("0xffff")?;
        let preimage_size = 100;
        let lookups_key = (preimage_hash.clone(), preimage_size);
        let fixture = EjectTestFixture::with_ejected_account(|account| {
            account.items_footprint = 2;
            account.octets_footprint = 81 + u64::from(preimage_size);
        });
        let state_provider = Arc::new(
            fixture
                .prepare_state_provider()
                .with_preimages_entry(
                    fixture.ejected_service,
                    preimage_hash.clone(),
                    AccountPreimagesEntry::new(Octets::from_vec(vec![0; preimage_size as usize])),
                )
                .with_lookups_entry(
                    fixture.ejected_service,
                    lookups_key.clone(),
                    AccountLookupsEntry::new(AccountLookupsEntryTimeslots::try_from(vec![
                        Timeslot::new(0),
                        Timeslot::new(10),
                    ])?),
                ),
        );
        let mut context = prepare_invocation_context(state_provider.clone()).await?;
        let hash_offset = (INIT_ZONE_SIZE + PAGE_SIZE) as MemAddress;
        let vm = VMStateBuilder::builder()
            .with_gas_counter(100_000)
            .with_reg(7, fixture.ejected_service)
            .with_reg(8, hash_offset)
            .with_reg(9, preimage_size)
            .with_mem_data(hash_offset, preimage_hash.as_slice())?
            .with_mem_readable_range(hash_offset..hash_offset + HASH_SIZE as MemAddress)?
            .build();

        AccumulateHostFunction::<MockStateManager>::host_forget(
            &vm,
            state_provider.clone(),
            &mut context,
            CURR_TIMESLOT_INDEX,
        )
        .await?;
        fixture.eject(state_provider, &mut context).await?;

        assert_removed(&context, fixture.ejected_service);
        // The state commit also removes the request and its preimage
        let ejected_sandbox = &context
            .get_accumulate_x()
            .unwrap()
            .partial_state
            .accounts_sandbox[&fixture.ejected_service];
        assert_eq!(
            ejected_sandbox.lookups[&lookups_key].status(),
            &SandboxEntryStatus::Removed
        );
        assert_eq!(
            ejected_sandbox.preimages[&preimage_hash].status(),
            &SandboxEntryStatus::Removed
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_eject_modified_service_and_recreate() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = EjectTestFixture::default();
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = InvocationContextBuilder::accumulate_context_builder_default(
            state_provider.clone(),
            ACCUMULATE_HOST,
        )
        .await?
        .with_registrar_service(ACCUMULATE_HOST)
        .build();

        transfer_nothing_to_ejected_service(state_provider.clone(), &mut context).await?;
        fixture.eject(state_provider.clone(), &mut context).await?;
        let res = AccumulateHostFunction::<MockStateManager>::host_new(
            &new_with_zero_params_vm(fixture.ejected_service.into())?,
            state_provider.clone(),
            &mut context,
            CURR_TIMESLOT_INDEX,
        )
        .await?;

        assert_eq!(res.vm_change.r7_write, Some(fixture.ejected_service.into()));
        let recreated_sandbox = &context
            .get_accumulate_x()
            .unwrap()
            .partial_state
            .accounts_sandbox[&fixture.ejected_service];
        // The new account replaces the ejected one, which is in the prior state
        assert_eq!(
            recreated_sandbox.metadata.status(),
            &SandboxEntryStatus::Updated
        );
        assert_eq!(
            recreated_sandbox
                .metadata
                .as_ref()
                .map(|metadata| metadata.created_at),
            Some(CURR_TIMESLOT_INDEX)
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_new_service_id_skips_service_ejected_in_same_invocation(
    ) -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let next_new_service_id = MIN_PUBLIC_SERVICE_ID;
        // The id after the next one, which is free again in the partial state after `eject`
        let ejected_service = next_new_service_id + 42;
        let fixture = EjectTestFixture {
            ejected_service_reg: ejected_service.into(),
            ejected_service,
            ..Default::default()
        };
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = InvocationContextBuilder::accumulate_context_builder_default(
            state_provider.clone(),
            ACCUMULATE_HOST,
        )
        .await?
        .with_next_new_service_id(next_new_service_id)
        .build();

        fixture.eject(state_provider.clone(), &mut context).await?;
        let res = AccumulateHostFunction::<MockStateManager>::host_new(
            &new_with_zero_params_vm(RegValue::MAX)?,
            state_provider,
            &mut context,
            CURR_TIMESLOT_INDEX,
        )
        .await?;

        assert_eq!(res.vm_change.r7_write, Some(next_new_service_id.into()));
        assert_eq!(
            context.get_accumulate_x().unwrap().next_new_service_id,
            ejected_service + 1
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_eject_payout_saturates() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        for (balance, supervisor_balance) in [(Balance::MAX - 99, 0), (0, Balance::MAX - 99)] {
            let fixture = EjectTestFixture::with_ejected_account(|account| {
                account.balance = balance;
                account.supervisor_balance = supervisor_balance;
            });
            let state_provider = Arc::new(fixture.prepare_state_provider());
            let mut context = prepare_invocation_context(state_provider.clone()).await?;

            fixture.eject(state_provider.clone(), &mut context).await?;

            assert_eq!(
                accumulate_host_balances(state_provider, &mut context).await?,
                (Balance::MAX, 7)
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_eject_service_not_found() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        // No service has the id 3, and a value of `2^32` or more names no service.
        // Unlike in the other host calls, `2^64 - 1` does not name the accumulate host either.
        for ejected_service_reg in [3, (1 << 32) + 2, RegValue::MAX] {
            EjectTestFixture {
                ejected_service_reg,
                ..Default::default()
            }
            .assert_rejected(HostCallReturnCode::WHO)
            .await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_eject_not_allowed_returns_huh() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        for fixture in [
            // The ejected service is its own supervisor
            EjectTestFixture::with_ejected_account(|account| account.supervisor_service_id = 2),
            // The ejected service is created in this block
            EjectTestFixture::with_ejected_account(|account| {
                account.created_at = CURR_TIMESLOT_INDEX
            }),
            // The ejected service holds an item
            EjectTestFixture::with_ejected_account(|account| account.items_footprint = 1),
            // The accumulate host is its own supervisor
            EjectTestFixture {
                ejected_service_reg: ACCUMULATE_HOST.into(),
                ejected_service: ACCUMULATE_HOST,
                ejected_account: AccountMetadata {
                    supervisor_service_id: ACCUMULATE_HOST,
                    ..Default::default()
                },
            },
        ] {
            fixture.assert_rejected(HostCallReturnCode::HUH).await?;
        }
        Ok(())
    }
}

mod query_tests {
    use super::*;

    struct QueryTestFixture {
        accumulate_host: ServiceId,
        service_id_reg: RegValue,
        queried_service: ServiceId,
        hash_offset: MemAddress,
        preimage_size: u32,
        timeslot_x: Timeslot,
        timeslot_y: Timeslot,
        timeslot_z: Timeslot,
        preimage_hash: Hash32,
        mem_readable_range: Range<MemAddress>,
    }

    impl Default for QueryTestFixture {
        fn default() -> Self {
            let hash_offset = (INIT_ZONE_SIZE + PAGE_SIZE) as MemAddress;
            let mem_readable_range = hash_offset..hash_offset + HASH_SIZE as MemAddress;
            Self {
                accumulate_host: 1,
                service_id_reg: RegValue::MAX,
                queried_service: 1,
                hash_offset,
                preimage_size: 100,
                timeslot_x: Timeslot::new(1),
                timeslot_y: Timeslot::new(2),
                timeslot_z: Timeslot::new(3),
                preimage_hash: Hash32::from_hex("0xffff").unwrap(),
                mem_readable_range,
            }
        }
    }

    impl QueryTestFixture {
        fn prepare_vm_builder(&self) -> Result<VMStateBuilder, Box<dyn Error>> {
            VMStateBuilder::builder()
                .with_pc(0)
                .with_gas_counter(100_000)
                .with_reg(7, self.service_id_reg)
                .with_reg(8, self.hash_offset)
                .with_reg(9, self.preimage_size)
                .with_mem_data(self.hash_offset, self.preimage_hash.as_slice())
        }

        fn prepare_state_provider_timeslots_0(&self) -> MockStateManager {
            MockStateManager::builder()
                .with_empty_account(self.accumulate_host)
                .with_empty_account(self.queried_service)
                .with_lookups_entry(
                    self.queried_service,
                    (self.preimage_hash.clone(), self.preimage_size),
                    AccountLookupsEntry {
                        value: AccountLookupsEntryTimeslots::try_from(vec![]).unwrap(),
                    },
                )
        }

        fn prepare_state_provider_timeslots_1(&self) -> MockStateManager {
            MockStateManager::builder()
                .with_empty_account(self.accumulate_host)
                .with_empty_account(self.queried_service)
                .with_lookups_entry(
                    self.queried_service,
                    (self.preimage_hash.clone(), self.preimage_size),
                    AccountLookupsEntry {
                        value: AccountLookupsEntryTimeslots::try_from(vec![self.timeslot_x])
                            .unwrap(),
                    },
                )
        }

        fn prepare_state_provider_timeslots_2(&self) -> MockStateManager {
            MockStateManager::builder()
                .with_empty_account(self.accumulate_host)
                .with_empty_account(self.queried_service)
                .with_lookups_entry(
                    self.queried_service,
                    (self.preimage_hash.clone(), self.preimage_size),
                    AccountLookupsEntry {
                        value: AccountLookupsEntryTimeslots::try_from(vec![
                            self.timeslot_x,
                            self.timeslot_y,
                        ])
                        .unwrap(),
                    },
                )
        }

        fn prepare_state_provider_timeslots_3(&self) -> MockStateManager {
            MockStateManager::builder()
                .with_empty_account(self.accumulate_host)
                .with_empty_account(self.queried_service)
                .with_lookups_entry(
                    self.queried_service,
                    (self.preimage_hash.clone(), self.preimage_size),
                    AccountLookupsEntry {
                        value: AccountLookupsEntryTimeslots::try_from(vec![
                            self.timeslot_x,
                            self.timeslot_y,
                            self.timeslot_z,
                        ])
                        .unwrap(),
                    },
                )
        }

        async fn prepare_invocation_context(
            &self,
            state_provider: Arc<MockStateManager>,
        ) -> Result<InvocationContext<MockStateManager>, Box<dyn Error>> {
            Ok(
                InvocationContextBuilder::accumulate_context_builder_default(
                    state_provider,
                    self.accumulate_host,
                )
                .await?
                .build(),
            )
        }

        fn host_call_result_successful_timeslots_0() -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Continue,
                vm_change: HostCallVMStateChange {
                    gas_charge: QUERY_GAS,
                    r7_write: Some(0),
                    r8_write: Some(0),
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }

        fn host_call_result_successful_timeslots_1(&self) -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Continue,
                vm_change: HostCallVMStateChange {
                    gas_charge: QUERY_GAS,
                    r7_write: Some(1 + (1 << 32) * self.timeslot_x.slot() as RegValue),
                    r8_write: Some(0),
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }

        fn host_call_result_successful_timeslots_2(&self) -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Continue,
                vm_change: HostCallVMStateChange {
                    gas_charge: QUERY_GAS,
                    r7_write: Some(2 + (1 << 32) * self.timeslot_x.slot() as RegValue),
                    r8_write: Some(self.timeslot_y.slot() as RegValue),
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }

        fn host_call_result_successful_timeslots_3(&self) -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Continue,
                vm_change: HostCallVMStateChange {
                    gas_charge: QUERY_GAS,
                    r7_write: Some(3 + (1 << 32) * self.timeslot_x.slot() as RegValue),
                    r8_write: Some(
                        self.timeslot_y.slot() as RegValue
                            + (1 << 32) * self.timeslot_z.slot() as RegValue,
                    ),
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }

        fn host_call_result_huh() -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Continue,
                vm_change: HostCallVMStateChange {
                    gas_charge: QUERY_GAS,
                    r7_write: Some(HostCallReturnCode::HUH as RegValue),
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }
    }

    #[tokio::test]
    async fn test_query_successful_timeslots_0() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = QueryTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider_timeslots_0());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_query(
            &vm,
            state_provider.clone(),
            &mut context,
        )
        .await?;
        assert_eq!(
            res,
            QueryTestFixture::host_call_result_successful_timeslots_0()
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_query_successful_timeslots_1() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = QueryTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider_timeslots_1());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_query(
            &vm,
            state_provider.clone(),
            &mut context,
        )
        .await?;
        assert_eq!(res, fixture.host_call_result_successful_timeslots_1());
        Ok(())
    }

    #[tokio::test]
    async fn test_query_successful_timeslots_2() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = QueryTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider_timeslots_2());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_query(
            &vm,
            state_provider.clone(),
            &mut context,
        )
        .await?;
        assert_eq!(res, fixture.host_call_result_successful_timeslots_2());
        Ok(())
    }

    #[tokio::test]
    async fn test_query_successful_timeslots_3() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = QueryTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider_timeslots_3());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_query(
            &vm,
            state_provider.clone(),
            &mut context,
        )
        .await?;
        assert_eq!(res, fixture.host_call_result_successful_timeslots_3());
        Ok(())
    }

    #[tokio::test]
    async fn test_query_other_service() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = QueryTestFixture {
            service_id_reg: 2,
            queried_service: 2,
            ..Default::default()
        };
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider_timeslots_3());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        let res = AccumulateHostFunction::<MockStateManager>::host_query(
            &vm,
            state_provider,
            &mut context,
        )
        .await?;
        assert_eq!(res, fixture.host_call_result_successful_timeslots_3());
        // Reading a service does not modify it
        assert_modified_services(&context, &[]);
        Ok(())
    }

    #[tokio::test]
    async fn test_query_service_not_found() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        // No service has the id 3, and `2^32 + 1` names no service even though service 1 exists
        for service_id_reg in [3, (1 << 32) + 1] {
            let fixture = QueryTestFixture {
                service_id_reg,
                ..Default::default()
            };
            for (is_hash_readable, expected_result) in [
                (
                    true,
                    HostCallResult::continue_with_return_code_and_gas(
                        HostCallReturnCode::WHO,
                        QUERY_GAS,
                    ),
                ),
                (false, HostCallResult::panic_with_gas(QUERY_GAS)),
            ] {
                let mut vm_builder = fixture.prepare_vm_builder()?;
                if is_hash_readable {
                    vm_builder =
                        vm_builder.with_mem_readable_range(fixture.mem_readable_range.clone())?;
                }
                let vm = vm_builder.build();
                let state_provider = Arc::new(fixture.prepare_state_provider_timeslots_0());
                let mut context = fixture
                    .prepare_invocation_context(state_provider.clone())
                    .await?;

                let res = AccumulateHostFunction::<MockStateManager>::host_query(
                    &vm,
                    state_provider,
                    &mut context,
                )
                .await?;
                assert_eq!(res, expected_result);
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_query_preimage_length_out_of_range_returns_huh() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = QueryTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_reg(9, OUT_OF_RANGE_PREIMAGE_LENGTH)
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider_timeslots_2());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result (`r8` is left unchanged)
        let res = AccumulateHostFunction::<MockStateManager>::host_query(
            &vm,
            state_provider.clone(),
            &mut context,
        )
        .await?;
        assert_eq!(res, QueryTestFixture::host_call_result_huh());
        Ok(())
    }

    #[tokio::test]
    async fn test_query_preimage_length_out_of_range_mem_not_readable_returns_huh(
    ) -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = QueryTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_reg(9, OUT_OF_RANGE_PREIMAGE_LENGTH)
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider_timeslots_2());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_query(
            &vm,
            state_provider.clone(),
            &mut context,
        )
        .await?;
        assert_eq!(res, QueryTestFixture::host_call_result_huh());
        Ok(())
    }

    #[tokio::test]
    async fn test_query_preimage_length_2_pow_32_returns_huh() -> Result<(), Box<dyn Error>> {
        let fixture = QueryTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_reg(9, 1u64 << 32)
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider_timeslots_0());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_query(
            &vm,
            state_provider,
            &mut context,
        )
        .await?;
        assert_eq!(res, QueryTestFixture::host_call_result_huh());
        Ok(())
    }

    #[tokio::test]
    async fn test_query_max_preimage_length_successful() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = QueryTestFixture {
            preimage_size: MAX_PREIMAGE_LENGTH,
            ..Default::default()
        };
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider_timeslots_2());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_query(
            &vm,
            state_provider.clone(),
            &mut context,
        )
        .await?;
        assert_eq!(res, fixture.host_call_result_successful_timeslots_2());
        Ok(())
    }
}

mod solicit_tests {
    use super::*;

    struct SolicitTestFixture {
        accumulate_host: ServiceId,
        service_id_reg: RegValue,
        soliciting_service: ServiceId,
        soliciting_service_supervisor: ServiceId,
        soliciting_service_balance: Balance,
        hash_offset: MemAddress,
        preimage_size: u32,
        timeslot_x: Timeslot,
        timeslot_y: Timeslot,
        curr_timeslot_index: TimeslotIndex,
        preimage_hash: Hash32,
        mem_readable_range: Range<MemAddress>,
    }

    impl Default for SolicitTestFixture {
        fn default() -> Self {
            let hash_offset = (INIT_ZONE_SIZE + PAGE_SIZE) as MemAddress;
            let mem_readable_range = hash_offset..hash_offset + HASH_SIZE as MemAddress;
            Self {
                accumulate_host: 1,
                service_id_reg: RegValue::MAX,
                soliciting_service: 1,
                soliciting_service_supervisor: 5,
                soliciting_service_balance: 100_000,
                hash_offset,
                preimage_size: 100,
                timeslot_x: Timeslot::new(1),
                timeslot_y: Timeslot::new(2),
                curr_timeslot_index: 3,
                preimage_hash: Hash32::from_hex("0xffff").unwrap(),
                mem_readable_range,
            }
        }
    }

    impl SolicitTestFixture {
        fn prepare_vm_builder(&self) -> Result<VMStateBuilder, Box<dyn Error>> {
            VMStateBuilder::builder()
                .with_pc(0)
                .with_gas_counter(100_000)
                .with_reg(7, self.service_id_reg)
                .with_reg(8, self.hash_offset)
                .with_reg(9, self.preimage_size)
                .with_mem_data(self.hash_offset, self.preimage_hash.as_slice())
        }

        fn prepare_state_provider_no_lookups_entry(&self) -> MockStateManager {
            MockStateManager::builder()
                .with_empty_account(self.accumulate_host)
                .with_empty_account(self.soliciting_service_supervisor)
                .with_account(
                    self.soliciting_service,
                    AccountMetadata {
                        supervisor_service_id: self.soliciting_service_supervisor,
                        balance: self.soliciting_service_balance,
                        ..Default::default()
                    },
                )
        }

        fn prepare_state_provider_timeslots_1(&self) -> MockStateManager {
            self.prepare_state_provider_no_lookups_entry()
                .with_lookups_entry(
                    self.soliciting_service,
                    (self.preimage_hash.clone(), self.preimage_size),
                    AccountLookupsEntry {
                        value: AccountLookupsEntryTimeslots::try_from(vec![self.timeslot_x])
                            .unwrap(),
                    },
                )
        }

        fn prepare_state_provider_timeslots_2(&self) -> MockStateManager {
            self.prepare_state_provider_no_lookups_entry()
                .with_lookups_entry(
                    self.soliciting_service,
                    (self.preimage_hash.clone(), self.preimage_size),
                    AccountLookupsEntry {
                        value: AccountLookupsEntryTimeslots::try_from(vec![
                            self.timeslot_x,
                            self.timeslot_y,
                        ])
                        .unwrap(),
                    },
                )
        }

        async fn prepare_invocation_context(
            &self,
            state_provider: Arc<MockStateManager>,
        ) -> Result<InvocationContext<MockStateManager>, Box<dyn Error>> {
            Ok(
                InvocationContextBuilder::accumulate_context_builder_default(
                    state_provider,
                    self.accumulate_host,
                )
                .await?
                .build(),
            )
        }

        fn host_call_result_successful() -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Continue,
                vm_change: HostCallVMStateChange {
                    gas_charge: SOLICIT_GAS,
                    r7_write: Some(HostCallReturnCode::OK as RegValue),
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }

        fn host_call_result_panic() -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Panic,
                vm_change: HostCallVMStateChange {
                    gas_charge: SOLICIT_GAS,
                    r7_write: None,
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }

        fn host_call_result_huh() -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Continue,
                vm_change: HostCallVMStateChange {
                    gas_charge: SOLICIT_GAS,
                    r7_write: Some(HostCallReturnCode::HUH as RegValue),
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }

        fn host_call_result_full() -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Continue,
                vm_change: HostCallVMStateChange {
                    gas_charge: SOLICIT_GAS,
                    r7_write: Some(HostCallReturnCode::FULL as RegValue),
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }
    }

    #[tokio::test]
    async fn test_solicit_successful_create_lookups_entry() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = SolicitTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider_no_lookups_entry());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_solicit(
            &vm,
            state_provider.clone(),
            &mut context,
            fixture.curr_timeslot_index,
        )
        .await?;
        assert_eq!(res, SolicitTestFixture::host_call_result_successful());

        // Check partial state after host-call
        let x = context.get_mut_accumulate_x().unwrap();
        let lookups_entry_updated = x
            .partial_state
            .accounts_sandbox
            .get_account_lookups_entry(
                state_provider,
                fixture.accumulate_host,
                &(fixture.preimage_hash.clone(), fixture.preimage_size),
            )
            .await?;
        assert!(lookups_entry_updated.is_some());
        assert_eq!(
            lookups_entry_updated.unwrap().entry.value,
            AccountLookupsEntryTimeslots::try_from(vec![])?
        );
        assert_modified_services(&context, &[fixture.accumulate_host]);
        Ok(())
    }

    #[tokio::test]
    async fn test_solicit_successful_push_timeslot() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = SolicitTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider_timeslots_2());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_solicit(
            &vm,
            state_provider.clone(),
            &mut context,
            fixture.curr_timeslot_index,
        )
        .await?;
        assert_eq!(res, SolicitTestFixture::host_call_result_successful());

        // Check partial state after host-call
        let x = context.get_mut_accumulate_x().unwrap();
        let lookups_entry_updated = x
            .partial_state
            .accounts_sandbox
            .get_account_lookups_entry(
                state_provider,
                fixture.accumulate_host,
                &(fixture.preimage_hash.clone(), fixture.preimage_size),
            )
            .await?
            .expect("Lookups inserted during initialization");
        assert_eq!(
            lookups_entry_updated.entry.value,
            AccountLookupsEntryTimeslots::try_from(vec![
                fixture.timeslot_x,
                fixture.timeslot_y,
                Timeslot::new(fixture.curr_timeslot_index)
            ])?
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_solicit_push_timeslot_checks_threshold_balance() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        // Pushing a timeslot keeps the footprint, and so the threshold balance `B_S` of an account without items
        for (soliciting_service_balance, expected_result, modified_services) in [
            (
                MIN_BASIC_BALANCE,
                SolicitTestFixture::host_call_result_successful(),
                &[1][..],
            ),
            (
                MIN_BASIC_BALANCE - 1,
                SolicitTestFixture::host_call_result_full(),
                &[],
            ),
        ] {
            let fixture = SolicitTestFixture {
                soliciting_service_balance,
                ..Default::default()
            };
            let vm = fixture
                .prepare_vm_builder()?
                .with_mem_readable_range(fixture.mem_readable_range.clone())?
                .build();
            let state_provider = Arc::new(fixture.prepare_state_provider_timeslots_2());
            let mut context = fixture
                .prepare_invocation_context(state_provider.clone())
                .await?;

            let res = AccumulateHostFunction::<MockStateManager>::host_solicit(
                &vm,
                state_provider,
                &mut context,
                fixture.curr_timeslot_index,
            )
            .await?;
            assert_eq!(res, expected_result);
            assert_modified_services(&context, modified_services);
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_solicit_for_named_service() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        for (service_id_reg, soliciting_service_supervisor, expected_return_code) in
            mutated_service_cases()
        {
            let is_solicited = matches!(expected_return_code, HostCallReturnCode::OK);
            let fixture = SolicitTestFixture {
                service_id_reg,
                soliciting_service: 2,
                soliciting_service_supervisor,
                // `HUH` precedes `FULL`
                soliciting_service_balance: if is_solicited { 100_000 } else { 0 },
                ..Default::default()
            };
            let vm = fixture
                .prepare_vm_builder()?
                .with_mem_readable_range(fixture.mem_readable_range.clone())?
                .build();
            let state_provider = Arc::new(fixture.prepare_state_provider_no_lookups_entry());
            let mut context = fixture
                .prepare_invocation_context(state_provider.clone())
                .await?;

            let res = AccumulateHostFunction::<MockStateManager>::host_solicit(
                &vm,
                state_provider.clone(),
                &mut context,
                fixture.curr_timeslot_index,
            )
            .await?;

            assert_eq!(
                res,
                HostCallResult::continue_with_return_code_and_gas(
                    expected_return_code,
                    SOLICIT_GAS
                )
            );
            let modified_services = if is_solicited { &[2][..] } else { &[] };
            assert_modified_services(&context, modified_services);
            let x = context.get_mut_accumulate_x().unwrap();
            let lookups_entry = x
                .partial_state
                .accounts_sandbox
                .get_account_lookups_entry(
                    state_provider.clone(),
                    fixture.soliciting_service,
                    &(fixture.preimage_hash.clone(), fixture.preimage_size),
                )
                .await?;
            assert_eq!(lookups_entry.is_some(), is_solicited);
            let items_footprint = x
                .partial_state
                .accounts_sandbox
                .get_account_metadata(state_provider, fixture.soliciting_service)
                .await?
                .map(|metadata| metadata.items_footprint);
            assert_eq!(items_footprint, Some(if is_solicited { 2 } else { 0 }));
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_solicit_service_not_found_mem_not_readable_panics() -> Result<(), Box<dyn Error>>
    {
        setup_tracing();
        let fixture = SolicitTestFixture {
            service_id_reg: 3,
            ..Default::default()
        };
        let vm = fixture.prepare_vm_builder()?.build();
        let state_provider = Arc::new(fixture.prepare_state_provider_no_lookups_entry());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        let res = AccumulateHostFunction::<MockStateManager>::host_solicit(
            &vm,
            state_provider,
            &mut context,
            fixture.curr_timeslot_index,
        )
        .await?;
        assert_eq!(res, SolicitTestFixture::host_call_result_panic());
        Ok(())
    }

    #[tokio::test]
    async fn test_solicit_mem_not_readable() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = SolicitTestFixture::default();
        let vm = fixture.prepare_vm_builder()?.build();
        let state_provider = Arc::new(fixture.prepare_state_provider_timeslots_2());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_solicit(
            &vm,
            state_provider.clone(),
            &mut context,
            fixture.curr_timeslot_index,
        )
        .await?;
        assert_eq!(res, SolicitTestFixture::host_call_result_panic());
        Ok(())
    }

    #[tokio::test]
    async fn test_solicit_preimage_already_provided() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = SolicitTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider_timeslots_1());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_solicit(
            &vm,
            state_provider.clone(),
            &mut context,
            fixture.curr_timeslot_index,
        )
        .await?;
        assert_eq!(res, SolicitTestFixture::host_call_result_huh());

        // Check partial state after host-call (should remain unchanged)
        let x = context.get_mut_accumulate_x().unwrap();
        let lookups_entry_updated = x
            .partial_state
            .accounts_sandbox
            .get_account_lookups_entry(
                state_provider,
                fixture.accumulate_host,
                &(fixture.preimage_hash.clone(), fixture.preimage_size),
            )
            .await?
            .expect("Lookups inserted during initialization");
        assert_eq!(
            lookups_entry_updated.entry.value,
            AccountLookupsEntryTimeslots::try_from(vec![fixture.timeslot_x,])?
        );
        assert_modified_services(&context, &[]);
        Ok(())
    }

    #[tokio::test]
    async fn test_solicit_insufficient_balance() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = SolicitTestFixture {
            soliciting_service_balance: 100, // Insufficient balance
            ..Default::default()
        };
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider_no_lookups_entry());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_solicit(
            &vm,
            state_provider.clone(),
            &mut context,
            fixture.curr_timeslot_index,
        )
        .await?;
        assert_eq!(res, SolicitTestFixture::host_call_result_full());

        // Check partial state after host-call (should remain unchanged)
        let x = context.get_mut_accumulate_x().unwrap();
        let lookups_entry_updated = x
            .partial_state
            .accounts_sandbox
            .get_account_lookups_entry(
                state_provider,
                fixture.accumulate_host,
                &(fixture.preimage_hash.clone(), fixture.preimage_size),
            )
            .await?;
        assert!(lookups_entry_updated.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn test_solicit_threshold_balance_backed_by_supervisor_balance(
    ) -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = SolicitTestFixture {
            soliciting_service_balance: Balance::MAX,
            ..Default::default()
        };
        // A new request takes the octets footprint to `2^64 − 1` and the items footprint to 2, and so the threshold balance past `2^64 − 1` by `B_S + 2 B_I`
        let new_request_octets_footprint = 81 + u64::from(fixture.preimage_size);
        let required_supervisor_balance = MIN_BASIC_BALANCE + 2 * MIN_BALANCE_PER_ITEM;
        for (supervisor_balance, expected_result) in [
            (
                required_supervisor_balance,
                SolicitTestFixture::host_call_result_successful(),
            ),
            (
                required_supervisor_balance - 1,
                SolicitTestFixture::host_call_result_full(),
            ),
        ] {
            let vm = fixture
                .prepare_vm_builder()?
                .with_mem_readable_range(fixture.mem_readable_range.clone())?
                .build();
            let state_provider = Arc::new(
                fixture
                    .prepare_state_provider_no_lookups_entry()
                    .with_supervisor_balance(fixture.accumulate_host, supervisor_balance)
                    .with_footprints(
                        fixture.accumulate_host,
                        0,
                        u64::MAX - new_request_octets_footprint,
                    ),
            );
            let mut context = fixture
                .prepare_invocation_context(state_provider.clone())
                .await?;

            let res = AccumulateHostFunction::<MockStateManager>::host_solicit(
                &vm,
                state_provider,
                &mut context,
                fixture.curr_timeslot_index,
            )
            .await?;
            assert_eq!(res, expected_result);
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_solicit_items_footprint_out_of_range_returns_full() -> Result<(), Box<dyn Error>>
    {
        setup_tracing();
        let fixture = SolicitTestFixture {
            soliciting_service_balance: Balance::MAX,
            ..Default::default()
        };
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        // A new lookups entry adds 2 items, which takes the items footprint to `2^32`
        let state_provider = Arc::new(
            fixture
                .prepare_state_provider_no_lookups_entry()
                .with_footprints(fixture.accumulate_host, u32::MAX - 1, 0),
        );
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_solicit(
            &vm,
            state_provider.clone(),
            &mut context,
            fixture.curr_timeslot_index,
        )
        .await?;
        assert_eq!(res, SolicitTestFixture::host_call_result_full());

        // Check partial state after host-call (no lookups entry added)
        let x = context.get_mut_accumulate_x().unwrap();
        assert!(x
            .partial_state
            .accounts_sandbox
            .get_account_lookups_entry(
                state_provider,
                fixture.accumulate_host,
                &(fixture.preimage_hash.clone(), fixture.preimage_size),
            )
            .await?
            .is_none());
        Ok(())
    }

    #[tokio::test]
    async fn test_solicit_preimage_length_out_of_range_returns_huh() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = SolicitTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_reg(9, OUT_OF_RANGE_PREIMAGE_LENGTH)
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider_no_lookups_entry());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_solicit(
            &vm,
            state_provider.clone(),
            &mut context,
            fixture.curr_timeslot_index,
        )
        .await?;
        assert_eq!(res, SolicitTestFixture::host_call_result_huh());

        // Check partial state after host-call (should remain unchanged)
        assert_account_sandbox_clean(&context, fixture.accumulate_host);
        Ok(())
    }

    #[tokio::test]
    async fn test_solicit_preimage_length_out_of_range_mem_not_readable_returns_huh(
    ) -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = SolicitTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_reg(9, OUT_OF_RANGE_PREIMAGE_LENGTH)
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider_no_lookups_entry());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_solicit(
            &vm,
            state_provider.clone(),
            &mut context,
            fixture.curr_timeslot_index,
        )
        .await?;
        assert_eq!(res, SolicitTestFixture::host_call_result_huh());
        Ok(())
    }

    #[tokio::test]
    async fn test_solicit_max_preimage_length_successful() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = SolicitTestFixture {
            preimage_size: MAX_PREIMAGE_LENGTH,
            ..Default::default()
        };
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider_timeslots_2());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_solicit(
            &vm,
            state_provider.clone(),
            &mut context,
            fixture.curr_timeslot_index,
        )
        .await?;
        assert_eq!(res, SolicitTestFixture::host_call_result_successful());

        // Check partial state after host-call
        let x = context.get_mut_accumulate_x().unwrap();
        let lookups_entry_updated = x
            .partial_state
            .accounts_sandbox
            .get_account_lookups_entry(
                state_provider,
                fixture.accumulate_host,
                &(fixture.preimage_hash.clone(), fixture.preimage_size),
            )
            .await?
            .expect("Lookups inserted during initialization");
        assert_eq!(
            lookups_entry_updated.entry.value,
            AccountLookupsEntryTimeslots::try_from(vec![
                fixture.timeslot_x,
                fixture.timeslot_y,
                Timeslot::new(fixture.curr_timeslot_index)
            ])?
        );
        Ok(())
    }
}

mod forget_tests {
    use super::*;

    struct ForgetTestFixture {
        accumulate_host: ServiceId,
        service_id_reg: RegValue,
        forgetting_service: ServiceId,
        forgetting_service_supervisor: ServiceId,
        hash_offset: MemAddress,
        preimage_size: u32,
        timeslot_x: Timeslot,
        timeslot_y: Timeslot,
        timeslot_z: Timeslot,
        curr_timeslot_index: TimeslotIndex,
        preimage_hash: Hash32,
        mem_readable_range: Range<MemAddress>,
    }

    impl Default for ForgetTestFixture {
        fn default() -> Self {
            let hash_offset = (INIT_ZONE_SIZE + PAGE_SIZE) as MemAddress;
            let mem_readable_range = hash_offset..hash_offset + HASH_SIZE as MemAddress;
            Self {
                accumulate_host: 1,
                service_id_reg: RegValue::MAX,
                forgetting_service: 1,
                forgetting_service_supervisor: 5,
                hash_offset,
                preimage_size: 100,
                timeslot_x: Timeslot::new(1),
                timeslot_y: Timeslot::new(2),
                timeslot_z: Timeslot::new(3),
                curr_timeslot_index: 20_000,
                preimage_hash: Hash32::from_hex("0xffff").unwrap(),
                mem_readable_range,
            }
        }
    }

    impl ForgetTestFixture {
        fn prepare_vm_builder(&self) -> Result<VMStateBuilder, Box<dyn Error>> {
            VMStateBuilder::builder()
                .with_pc(0)
                .with_gas_counter(100_000)
                .with_reg(7, self.service_id_reg)
                .with_reg(8, self.hash_offset)
                .with_reg(9, self.preimage_size)
                .with_mem_data(self.hash_offset, self.preimage_hash.as_slice())
        }

        fn prepare_state_provider_no_lookups_entry(&self) -> MockStateManager {
            MockStateManager::builder()
                .with_empty_account(self.accumulate_host)
                .with_empty_account(self.forgetting_service_supervisor)
                .with_account(
                    self.forgetting_service,
                    AccountMetadata {
                        supervisor_service_id: self.forgetting_service_supervisor,
                        ..Default::default()
                    },
                )
        }

        fn prepare_state_provider_timeslots_0(&self) -> MockStateManager {
            self.prepare_state_provider_no_lookups_entry()
                .with_preimages_entry(
                    self.forgetting_service,
                    self.preimage_hash.clone(),
                    AccountPreimagesEntry {
                        value: Octets::from_vec(vec![0; self.preimage_size as usize]),
                    },
                )
                .with_lookups_entry(
                    self.forgetting_service,
                    (self.preimage_hash.clone(), self.preimage_size),
                    AccountLookupsEntry {
                        value: AccountLookupsEntryTimeslots::try_from(vec![]).unwrap(),
                    },
                )
        }

        fn prepare_state_provider_timeslots_1(&self) -> MockStateManager {
            self.prepare_state_provider_no_lookups_entry()
                .with_preimages_entry(
                    self.forgetting_service,
                    self.preimage_hash.clone(),
                    AccountPreimagesEntry {
                        value: Octets::from_vec(vec![0; self.preimage_size as usize]),
                    },
                )
                .with_lookups_entry(
                    self.forgetting_service,
                    (self.preimage_hash.clone(), self.preimage_size),
                    AccountLookupsEntry {
                        value: AccountLookupsEntryTimeslots::try_from(vec![self.timeslot_x])
                            .unwrap(),
                    },
                )
        }

        fn prepare_state_provider_timeslots_2(&self) -> MockStateManager {
            self.prepare_state_provider_no_lookups_entry()
                .with_preimages_entry(
                    self.forgetting_service,
                    self.preimage_hash.clone(),
                    AccountPreimagesEntry {
                        value: Octets::from_vec(vec![0; self.preimage_size as usize]),
                    },
                )
                .with_lookups_entry(
                    self.forgetting_service,
                    (self.preimage_hash.clone(), self.preimage_size),
                    AccountLookupsEntry {
                        value: AccountLookupsEntryTimeslots::try_from(vec![
                            self.timeslot_x,
                            self.timeslot_y,
                        ])
                        .unwrap(),
                    },
                )
        }

        fn prepare_state_provider_timeslots_3(&self) -> MockStateManager {
            self.prepare_state_provider_no_lookups_entry()
                .with_preimages_entry(
                    self.forgetting_service,
                    self.preimage_hash.clone(),
                    AccountPreimagesEntry {
                        value: Octets::from_vec(vec![0; self.preimage_size as usize]),
                    },
                )
                .with_lookups_entry(
                    self.forgetting_service,
                    (self.preimage_hash.clone(), self.preimage_size),
                    AccountLookupsEntry {
                        value: AccountLookupsEntryTimeslots::try_from(vec![
                            self.timeslot_x,
                            self.timeslot_y,
                            self.timeslot_z,
                        ])
                        .unwrap(),
                    },
                )
        }

        async fn prepare_invocation_context(
            &self,
            state_provider: Arc<MockStateManager>,
        ) -> Result<InvocationContext<MockStateManager>, Box<dyn Error>> {
            Ok(
                InvocationContextBuilder::accumulate_context_builder_default(
                    state_provider,
                    self.accumulate_host,
                )
                .await?
                .build(),
            )
        }

        fn host_call_result_successful() -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Continue,
                vm_change: HostCallVMStateChange {
                    gas_charge: FORGET_GAS,
                    r7_write: Some(HostCallReturnCode::OK as RegValue),
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }

        fn host_call_result_panic() -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Panic,
                vm_change: HostCallVMStateChange {
                    gas_charge: FORGET_GAS,
                    r7_write: None,
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }

        fn host_call_result_huh() -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Continue,
                vm_change: HostCallVMStateChange {
                    gas_charge: FORGET_GAS,
                    r7_write: Some(HostCallReturnCode::HUH as RegValue),
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }

        async fn assert_preimages_and_lookups_entries_removed(
            context: &mut InvocationContext<MockStateManager>,
            state_provider: Arc<MockStateManager>,
            fixture: &ForgetTestFixture,
        ) -> Result<(), Box<dyn Error>> {
            let x = context.get_mut_accumulate_x().unwrap();
            // preimages & lookups entries removed from the partial state
            assert!(x
                .partial_state
                .accounts_sandbox
                .get_account_preimages_entry(
                    state_provider.clone(),
                    fixture.accumulate_host,
                    &fixture.preimage_hash
                )
                .await?
                .is_none());
            assert!(x
                .partial_state
                .accounts_sandbox
                .get_account_lookups_entry(
                    state_provider.clone(),
                    fixture.accumulate_host,
                    &(fixture.preimage_hash.clone(), fixture.preimage_size)
                )
                .await?
                .is_none());
            Ok(())
        }
    }

    #[tokio::test]
    async fn test_forget_successful_timeslots_0_keeps_preimages_entry() -> Result<(), Box<dyn Error>>
    {
        let fixture = ForgetTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider_timeslots_0());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_forget(
            &vm,
            state_provider.clone(),
            &mut context,
            fixture.curr_timeslot_index,
        )
        .await?;
        assert_eq!(res, ForgetTestFixture::host_call_result_successful());
        assert_modified_services(&context, &[fixture.accumulate_host]);

        // Check partial state after host-call
        // Only the lookups entry is removed, and the preimages entry of the hash stays
        let x = context.get_mut_accumulate_x().unwrap();
        assert!(x
            .partial_state
            .accounts_sandbox
            .get_account_lookups_entry(
                state_provider.clone(),
                fixture.accumulate_host,
                &(fixture.preimage_hash.clone(), fixture.preimage_size)
            )
            .await?
            .is_none());
        assert!(x
            .partial_state
            .accounts_sandbox
            .get_account_preimages_entry(
                state_provider,
                fixture.accumulate_host,
                &fixture.preimage_hash
            )
            .await?
            .is_some());
        Ok(())
    }

    #[tokio::test]
    async fn test_forget_successful_timeslots_1() -> Result<(), Box<dyn Error>> {
        let fixture = ForgetTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider_timeslots_1());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_forget(
            &vm,
            state_provider.clone(),
            &mut context,
            fixture.curr_timeslot_index,
        )
        .await?;
        assert_eq!(res, ForgetTestFixture::host_call_result_successful());
        assert_modified_services(&context, &[fixture.accumulate_host]);

        // Check partial state after host-call
        let x = context.get_mut_accumulate_x().unwrap();
        assert_eq!(
            x.partial_state
                .accounts_sandbox
                .get_account_lookups_entry(
                    state_provider.clone(),
                    fixture.accumulate_host,
                    &(fixture.preimage_hash.clone(), fixture.preimage_size)
                )
                .await?
                .unwrap()
                .entry,
            AccountLookupsEntry {
                value: AccountLookupsEntryTimeslots::try_from(vec![
                    fixture.timeslot_x,
                    Timeslot::new(fixture.curr_timeslot_index)
                ])
                .unwrap()
            }
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_forget_successful_timeslots_2() -> Result<(), Box<dyn Error>> {
        let fixture = ForgetTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider_timeslots_2());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_forget(
            &vm,
            state_provider.clone(),
            &mut context,
            fixture.curr_timeslot_index,
        )
        .await?;
        assert_eq!(res, ForgetTestFixture::host_call_result_successful());
        assert_modified_services(&context, &[fixture.accumulate_host]);

        // Check partial state after host-call
        // preimages & lookups entries removed from the partial state
        ForgetTestFixture::assert_preimages_and_lookups_entries_removed(
            &mut context,
            state_provider,
            &fixture,
        )
        .await?;
        Ok(())
    }

    #[tokio::test]
    async fn test_forget_successful_timeslots_3() -> Result<(), Box<dyn Error>> {
        let fixture = ForgetTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider_timeslots_3());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_forget(
            &vm,
            state_provider.clone(),
            &mut context,
            fixture.curr_timeslot_index,
        )
        .await?;
        assert_eq!(res, ForgetTestFixture::host_call_result_successful());
        assert_modified_services(&context, &[fixture.accumulate_host]);

        // Check partial state after host-call
        let x = context.get_mut_accumulate_x().unwrap();
        assert_eq!(
            x.partial_state
                .accounts_sandbox
                .get_account_lookups_entry(
                    state_provider.clone(),
                    fixture.accumulate_host,
                    &(fixture.preimage_hash.clone(), fixture.preimage_size)
                )
                .await?
                .unwrap()
                .entry,
            AccountLookupsEntry {
                value: AccountLookupsEntryTimeslots::try_from(vec![
                    fixture.timeslot_z,
                    Timeslot::new(fixture.curr_timeslot_index)
                ])
                .unwrap()
            }
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_forget_for_named_service() -> Result<(), Box<dyn Error>> {
        for (service_id_reg, forgetting_service_supervisor, expected_return_code) in
            mutated_service_cases()
        {
            let fixture = ForgetTestFixture {
                service_id_reg,
                forgetting_service: 2,
                forgetting_service_supervisor,
                ..Default::default()
            };
            let vm = fixture
                .prepare_vm_builder()?
                .with_mem_readable_range(fixture.mem_readable_range.clone())?
                .build();
            let state_provider = Arc::new(fixture.prepare_state_provider_timeslots_0());
            let mut context = fixture
                .prepare_invocation_context(state_provider.clone())
                .await?;

            let res = AccumulateHostFunction::<MockStateManager>::host_forget(
                &vm,
                state_provider.clone(),
                &mut context,
                fixture.curr_timeslot_index,
            )
            .await?;

            let is_forgotten = matches!(expected_return_code, HostCallReturnCode::OK);
            assert_eq!(
                res,
                HostCallResult::continue_with_return_code_and_gas(expected_return_code, FORGET_GAS)
            );
            let modified_services = if is_forgotten { &[2][..] } else { &[] };
            assert_modified_services(&context, modified_services);
            let x = context.get_mut_accumulate_x().unwrap();
            let lookups_entry = x
                .partial_state
                .accounts_sandbox
                .get_account_lookups_entry(
                    state_provider,
                    fixture.forgetting_service,
                    &(fixture.preimage_hash.clone(), fixture.preimage_size),
                )
                .await?;
            assert_eq!(lookups_entry.is_none(), is_forgotten);
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_forget_service_not_found_mem_not_readable_panics() -> Result<(), Box<dyn Error>> {
        let fixture = ForgetTestFixture {
            service_id_reg: 3,
            ..Default::default()
        };
        let vm = fixture.prepare_vm_builder()?.build();
        let state_provider = Arc::new(fixture.prepare_state_provider_timeslots_0());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        let res = AccumulateHostFunction::<MockStateManager>::host_forget(
            &vm,
            state_provider,
            &mut context,
            fixture.curr_timeslot_index,
        )
        .await?;
        assert_eq!(res, ForgetTestFixture::host_call_result_panic());
        Ok(())
    }

    #[tokio::test]
    async fn test_forget_mem_not_readable() -> Result<(), Box<dyn Error>> {
        let fixture = ForgetTestFixture::default();
        let vm = fixture.prepare_vm_builder()?.build();
        let state_provider = Arc::new(fixture.prepare_state_provider_timeslots_0());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_forget(
            &vm,
            state_provider.clone(),
            &mut context,
            fixture.curr_timeslot_index,
        )
        .await?;
        assert_eq!(res, ForgetTestFixture::host_call_result_panic());

        Ok(())
    }

    #[tokio::test]
    async fn test_forget_lookups_entry_not_found() -> Result<(), Box<dyn Error>> {
        let fixture = ForgetTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider_no_lookups_entry());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_forget(
            &vm,
            state_provider.clone(),
            &mut context,
            fixture.curr_timeslot_index,
        )
        .await?;
        assert_eq!(res, ForgetTestFixture::host_call_result_huh());
        assert_modified_services(&context, &[]);
        Ok(())
    }

    #[tokio::test]
    async fn test_forget_preimage_not_expired() -> Result<(), Box<dyn Error>> {
        let fixture = ForgetTestFixture {
            curr_timeslot_index: 4,
            ..Default::default()
        };
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider_timeslots_2());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_forget(
            &vm,
            state_provider.clone(),
            &mut context,
            fixture.curr_timeslot_index,
        )
        .await?;
        assert_eq!(res, ForgetTestFixture::host_call_result_huh());
        Ok(())
    }

    #[tokio::test]
    async fn test_forget_preimage_length_out_of_range_returns_huh() -> Result<(), Box<dyn Error>> {
        let fixture = ForgetTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_reg(9, OUT_OF_RANGE_PREIMAGE_LENGTH)
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider_timeslots_0());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_forget(
            &vm,
            state_provider.clone(),
            &mut context,
            fixture.curr_timeslot_index,
        )
        .await?;
        assert_eq!(res, ForgetTestFixture::host_call_result_huh());

        // Check partial state after host-call (should remain unchanged)
        assert_account_sandbox_clean(&context, fixture.accumulate_host);
        Ok(())
    }

    #[tokio::test]
    async fn test_forget_preimage_length_out_of_range_mem_not_readable_returns_huh(
    ) -> Result<(), Box<dyn Error>> {
        let fixture = ForgetTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_reg(9, OUT_OF_RANGE_PREIMAGE_LENGTH)
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider_timeslots_0());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_forget(
            &vm,
            state_provider.clone(),
            &mut context,
            fixture.curr_timeslot_index,
        )
        .await?;
        assert_eq!(res, ForgetTestFixture::host_call_result_huh());
        Ok(())
    }

    #[tokio::test]
    async fn test_forget_max_preimage_length_successful() -> Result<(), Box<dyn Error>> {
        let fixture = ForgetTestFixture {
            preimage_size: MAX_PREIMAGE_LENGTH,
            ..Default::default()
        };
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        // Only the lookups entry, since a preimages entry of `2^32 − 3` octets is too large to build
        let state_provider = Arc::new(
            fixture
                .prepare_state_provider_no_lookups_entry()
                .with_lookups_entry(
                    fixture.accumulate_host,
                    (fixture.preimage_hash.clone(), fixture.preimage_size),
                    AccountLookupsEntry {
                        value: AccountLookupsEntryTimeslots::try_from(vec![fixture.timeslot_x])?,
                    },
                ),
        );
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_forget(
            &vm,
            state_provider.clone(),
            &mut context,
            fixture.curr_timeslot_index,
        )
        .await?;
        assert_eq!(res, ForgetTestFixture::host_call_result_successful());
        assert_modified_services(&context, &[fixture.accumulate_host]);

        // Check partial state after host-call
        let x = context.get_mut_accumulate_x().unwrap();
        assert_eq!(
            x.partial_state
                .accounts_sandbox
                .get_account_lookups_entry(
                    state_provider.clone(),
                    fixture.accumulate_host,
                    &(fixture.preimage_hash.clone(), fixture.preimage_size)
                )
                .await?
                .unwrap()
                .entry,
            AccountLookupsEntry {
                value: AccountLookupsEntryTimeslots::try_from(vec![
                    fixture.timeslot_x,
                    Timeslot::new(fixture.curr_timeslot_index)
                ])?
            }
        );
        Ok(())
    }
}

mod yield_tests {
    use super::*;

    struct YieldTestFixture {
        accumulate_host: ServiceId,
        hash_offset: MemAddress,
        accumulate_result_hash: Hash32,
        mem_readable_range: Range<MemAddress>,
    }

    impl Default for YieldTestFixture {
        fn default() -> Self {
            let hash_offset = (INIT_ZONE_SIZE + PAGE_SIZE) as MemAddress;
            let mem_readable_range = hash_offset..hash_offset + HASH_SIZE as MemAddress;
            Self {
                accumulate_host: 1,
                hash_offset,
                accumulate_result_hash: Hash32::from_hex("0xaaaa").unwrap(),
                mem_readable_range,
            }
        }
    }

    impl YieldTestFixture {
        fn prepare_vm_builder(&self) -> Result<VMStateBuilder, Box<dyn Error>> {
            VMStateBuilder::builder()
                .with_pc(0)
                .with_gas_counter(100_000)
                .with_reg(7, self.hash_offset)
                .with_mem_data(self.hash_offset, self.accumulate_result_hash.as_slice())
        }

        fn prepare_state_provider(&self) -> MockStateManager {
            MockStateManager::builder().with_empty_account(self.accumulate_host)
        }

        async fn prepare_invocation_context(
            &self,
            state_provider: Arc<MockStateManager>,
        ) -> Result<InvocationContext<MockStateManager>, Box<dyn Error>> {
            Ok(
                InvocationContextBuilder::accumulate_context_builder_default(
                    state_provider,
                    self.accumulate_host,
                )
                .await?
                .build(),
            )
        }

        fn host_call_result_successful() -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Continue,
                vm_change: HostCallVMStateChange {
                    gas_charge: YIELD_GAS,
                    r7_write: Some(HostCallReturnCode::OK as RegValue),
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }

        fn host_call_result_panic() -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Panic,
                vm_change: HostCallVMStateChange {
                    gas_charge: YIELD_GAS,
                    r7_write: None,
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }
    }

    #[tokio::test]
    async fn test_yield_successful() -> Result<(), Box<dyn Error>> {
        let fixture = YieldTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_yield(&vm, &mut context).await?;
        assert_eq!(res, YieldTestFixture::host_call_result_successful());

        // Check partial state after host-call
        let x = context.get_accumulate_x().unwrap();
        assert_eq!(
            x.yielded_accumulate_hash,
            Some(fixture.accumulate_result_hash)
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_yield_mem_not_readable() -> Result<(), Box<dyn Error>> {
        let fixture = YieldTestFixture::default();
        let vm = fixture.prepare_vm_builder()?.build();
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_yield(&vm, &mut context).await?;
        assert_eq!(res, YieldTestFixture::host_call_result_panic());
        Ok(())
    }
}

mod provide_tests {
    use super::*;

    /// Gas usage `g` of `provide` for the preimage size `r9`.
    fn gas(vm: &VMState) -> UnsignedGas {
        PROVIDE_BASE_GAS.saturating_add(memory_sized_gas(
            PROVIDE_GAS_PER_1024_OCTETS,
            vm.read_reg(9),
        ))
    }

    struct ProvideTestFixture {
        accumulate_host: ServiceId,
        provide_service: ServiceId,
        preimage_offset: MemAddress,
        preimage_size: u32,
        preimage_data: Vec<u8>,
        preimage_hash: Hash32,
        mem_readable_range: Range<MemAddress>,
    }

    impl Default for ProvideTestFixture {
        fn default() -> Self {
            let preimage_offset = (INIT_ZONE_SIZE + PAGE_SIZE) as MemAddress;
            let mem_readable_range = preimage_offset..preimage_offset + HASH_SIZE as MemAddress;
            let preimage_size = 100u32;
            let preimage_data = vec![0; preimage_size as usize];
            let preimage_hash = hash::<Blake2b256>(preimage_data.as_slice()).unwrap();
            Self {
                accumulate_host: 1,
                provide_service: 2,
                preimage_offset,
                preimage_size,
                preimage_data,
                preimage_hash,
                mem_readable_range,
            }
        }
    }

    impl ProvideTestFixture {
        fn prepare_vm_builder(&self) -> Result<VMStateBuilder, Box<dyn Error>> {
            VMStateBuilder::builder()
                .with_pc(0)
                .with_gas_counter(100_000)
                .with_reg(7, self.provide_service)
                .with_reg(8, self.preimage_offset)
                .with_reg(9, self.preimage_size)
                .with_mem_data(self.preimage_offset, self.preimage_data.as_slice())
        }

        fn prepare_state_provider(&self) -> MockStateManager {
            MockStateManager::builder()
                .with_empty_account(self.provide_service)
                .with_lookups_entry(
                    self.provide_service,
                    (self.preimage_hash.clone(), self.preimage_size),
                    AccountLookupsEntry {
                        value: AccountLookupsEntryTimeslots::try_from(vec![]).unwrap(),
                    },
                )
        }

        fn prepare_state_provider_no_account(&self) -> MockStateManager {
            MockStateManager::builder()
        }

        fn prepare_state_provider_preimage_not_solicited(&self) -> MockStateManager {
            MockStateManager::builder().with_empty_account(self.provide_service)
        }

        async fn prepare_invocation_context(
            &self,
            state_provider: Arc<MockStateManager>,
        ) -> Result<InvocationContext<MockStateManager>, Box<dyn Error>> {
            Ok(
                InvocationContextBuilder::accumulate_context_builder_default(
                    state_provider,
                    self.accumulate_host,
                )
                .await?
                .build(),
            )
        }

        async fn prepare_invocation_context_preimage_provided(
            &self,
            state_provider: Arc<MockStateManager>,
        ) -> Result<InvocationContext<MockStateManager>, Box<dyn Error>> {
            Ok(
                InvocationContextBuilder::accumulate_context_builder_default(
                    state_provider,
                    self.accumulate_host,
                )
                .await?
                .with_preimage_provided((
                    self.provide_service,
                    Octets::from_vec(self.preimage_data.clone()),
                ))
                .build(),
            )
        }

        fn host_call_result_successful(vm: &VMState) -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Continue,
                vm_change: HostCallVMStateChange {
                    gas_charge: gas(vm),
                    r7_write: Some(HostCallReturnCode::OK as RegValue),
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }

        fn host_call_result_panic(vm: &VMState) -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Panic,
                vm_change: HostCallVMStateChange {
                    gas_charge: gas(vm),
                    r7_write: None,
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }

        fn host_call_result_who(vm: &VMState) -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Continue,
                vm_change: HostCallVMStateChange {
                    gas_charge: gas(vm),
                    r7_write: Some(HostCallReturnCode::WHO as RegValue),
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }

        fn host_call_result_huh(vm: &VMState) -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Continue,
                vm_change: HostCallVMStateChange {
                    gas_charge: gas(vm),
                    r7_write: Some(HostCallReturnCode::HUH as RegValue),
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }
    }

    #[tokio::test]
    async fn test_provide_successful() -> Result<(), Box<dyn Error>> {
        let fixture = ProvideTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_provide(
            fixture.provide_service,
            &vm,
            state_provider.clone(),
            &mut context,
        )
        .await?;
        assert_eq!(res, ProvideTestFixture::host_call_result_successful(&vm));

        // Check partial state after host-call
        let x = context.get_mut_accumulate_x().unwrap();
        assert!(x.provided_preimages.contains(&(
            fixture.provide_service,
            Octets::from_vec(fixture.preimage_data.clone())
        )));
        Ok(())
    }

    #[tokio::test]
    async fn test_provide_success_accumulate_host() -> Result<(), Box<dyn Error>> {
        let mut fixture = ProvideTestFixture::default();
        fixture.provide_service = fixture.accumulate_host;
        let vm = fixture
            .prepare_vm_builder()?
            .with_reg(7, u64::MAX)
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_provide(
            fixture.provide_service,
            &vm,
            state_provider.clone(),
            &mut context,
        )
        .await?;
        assert_eq!(res, ProvideTestFixture::host_call_result_successful(&vm));

        // Check partial state after host-call
        let x = context.get_mut_accumulate_x().unwrap();
        assert!(x.provided_preimages.contains(&(
            fixture.provide_service,
            Octets::from_vec(fixture.preimage_data.clone())
        )));
        Ok(())
    }

    #[tokio::test]
    async fn test_provide_mem_not_readable() -> Result<(), Box<dyn Error>> {
        let fixture = ProvideTestFixture::default();
        let vm = fixture.prepare_vm_builder()?.build();
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_provide(
            fixture.provide_service,
            &vm,
            state_provider.clone(),
            &mut context,
        )
        .await?;
        assert_eq!(res, ProvideTestFixture::host_call_result_panic(&vm));

        // Check partial state after host-call (should remain unchanged)
        let x = context.get_mut_accumulate_x().unwrap();
        assert!(!x.provided_preimages.contains(&(
            fixture.provide_service,
            Octets::from_vec(fixture.preimage_data.clone())
        )));
        Ok(())
    }

    #[tokio::test]
    async fn test_provide_account_not_found() -> Result<(), Box<dyn Error>> {
        let fixture = ProvideTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider_no_account());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_provide(
            fixture.provide_service,
            &vm,
            state_provider.clone(),
            &mut context,
        )
        .await?;
        assert_eq!(res, ProvideTestFixture::host_call_result_who(&vm));

        // Check partial state after host-call (should remain unchanged)
        let x = context.get_mut_accumulate_x().unwrap();
        assert!(!x.provided_preimages.contains(&(
            fixture.provide_service,
            Octets::from_vec(fixture.preimage_data.clone())
        )));
        Ok(())
    }

    #[tokio::test]
    async fn test_provide_service_id_out_of_range_returns_who() -> Result<(), Box<dyn Error>> {
        let fixture = ProvideTestFixture::default();
        let out_of_range_service = (1u64 << 32) + fixture.provide_service as u64;
        let vm = fixture
            .prepare_vm_builder()?
            .with_reg(7, out_of_range_service)
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_provide(
            fixture.provide_service,
            &vm,
            state_provider.clone(),
            &mut context,
        )
        .await?;
        assert_eq!(res, ProvideTestFixture::host_call_result_who(&vm));

        // Check partial state after host-call (should remain unchanged)
        let x = context.get_mut_accumulate_x().unwrap();
        assert!(!x.provided_preimages.contains(&(
            fixture.provide_service,
            Octets::from_vec(fixture.preimage_data.clone())
        )));
        Ok(())
    }

    #[tokio::test]
    async fn test_provide_invalid_service_id_returns_who() -> Result<(), Box<dyn Error>> {
        let fixture = ProvideTestFixture::default();
        let invalid_service_id = u64::from(u32::MAX) + 1;
        let spoofed_service_id = 0;
        let vm = fixture
            .prepare_vm_builder()?
            .with_reg(7, invalid_service_id)
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider = Arc::new(
            MockStateManager::builder()
                .with_empty_account(fixture.accumulate_host)
                .with_empty_account(spoofed_service_id)
                .with_lookups_entry(
                    spoofed_service_id,
                    (fixture.preimage_hash.clone(), fixture.preimage_size),
                    AccountLookupsEntry {
                        value: AccountLookupsEntryTimeslots::try_from(vec![]).unwrap(),
                    },
                ),
        );
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_provide(
            fixture.accumulate_host,
            &vm,
            state_provider.clone(),
            &mut context,
        )
        .await?;
        assert_eq!(res, ProvideTestFixture::host_call_result_who(&vm));

        // Check partial state after host-call (should remain unchanged)
        let x = context.get_mut_accumulate_x().unwrap();
        assert!(!x.provided_preimages.contains(&(
            spoofed_service_id,
            Octets::from_vec(fixture.preimage_data.clone())
        )));
        Ok(())
    }

    #[tokio::test]
    async fn test_provide_preimage_not_solicited() -> Result<(), Box<dyn Error>> {
        let fixture = ProvideTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider_preimage_not_solicited());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_provide(
            fixture.provide_service,
            &vm,
            state_provider.clone(),
            &mut context,
        )
        .await?;
        assert_eq!(res, ProvideTestFixture::host_call_result_huh(&vm));

        // Check partial state after host-call (should remain unchanged)
        let x = context.get_mut_accumulate_x().unwrap();
        assert!(!x.provided_preimages.contains(&(
            fixture.provide_service,
            Octets::from_vec(fixture.preimage_data.clone())
        )));
        Ok(())
    }

    #[tokio::test]
    async fn test_provide_preimage_already_provided() -> Result<(), Box<dyn Error>> {
        let fixture = ProvideTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = fixture
            .prepare_invocation_context_preimage_provided(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_provide(
            fixture.provide_service,
            &vm,
            state_provider.clone(),
            &mut context,
        )
        .await?;
        assert_eq!(res, ProvideTestFixture::host_call_result_huh(&vm));
        Ok(())
    }

    #[tokio::test]
    async fn test_provide_preimage_length_out_of_range_returns_huh() -> Result<(), Box<dyn Error>> {
        let fixture = ProvideTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            // Covers the gas per 1024 octets of the size
            .with_gas_counter(1 << 40)
            .with_reg(9, OUT_OF_RANGE_PREIMAGE_LENGTH)
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_provide(
            fixture.provide_service,
            &vm,
            state_provider.clone(),
            &mut context,
        )
        .await?;
        assert_eq!(res, ProvideTestFixture::host_call_result_huh(&vm));

        // Check partial state after host-call (should remain unchanged)
        let x = context.get_mut_accumulate_x().unwrap();
        assert!(x.provided_preimages.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn test_provide_preimage_length_out_of_range_mem_not_readable_returns_huh(
    ) -> Result<(), Box<dyn Error>> {
        let fixture = ProvideTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            // Covers the gas per 1024 octets of the size
            .with_gas_counter(1 << 40)
            .with_reg(9, OUT_OF_RANGE_PREIMAGE_LENGTH)
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = AccumulateHostFunction::<MockStateManager>::host_provide(
            fixture.provide_service,
            &vm,
            state_provider.clone(),
            &mut context,
        )
        .await?;
        assert_eq!(res, ProvideTestFixture::host_call_result_huh(&vm));
        Ok(())
    }

    #[tokio::test]
    async fn test_provide_max_preimage_length_exceeds_readable_mem_panics(
    ) -> Result<(), Box<dyn Error>> {
        let fixture = ProvideTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            // Covers the gas per 1024 octets of the size
            .with_gas_counter(1 << 40)
            .with_reg(9, MAX_PREIMAGE_LENGTH)
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result (the size passes the bound, then the `2^32 − 3` octets are unreadable)
        let res = AccumulateHostFunction::<MockStateManager>::host_provide(
            fixture.provide_service,
            &vm,
            state_provider.clone(),
            &mut context,
        )
        .await?;
        assert_eq!(res, ProvideTestFixture::host_call_result_panic(&vm));
        Ok(())
    }

    #[tokio::test]
    async fn test_provide_empty_preimage_at_offset_beyond_memory() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        // The service does not exist
        let fixture = ProvideTestFixture::default();
        let vm = VMStateBuilder::builder()
            .with_gas_counter(100_000)
            .with_reg(7, fixture.provide_service)
            .with_reg(8, OFFSET_BEYOND_MEMORY)
            .with_reg(9, 0u64)
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider_no_account());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        let res = AccumulateHostFunction::<MockStateManager>::host_provide(
            fixture.accumulate_host,
            &vm,
            state_provider,
            &mut context,
        )
        .await?;
        assert_eq!(
            res,
            HostCallResult::continue_with_return_code_and_gas(HostCallReturnCode::WHO, gas(&vm))
        );
        Ok(())
    }
}

mod supervisor_tests {
    use super::*;

    const ACCUMULATE_HOST: ServiceId = 1;
    const JUNIOR: ServiceId = 2;
    const NEW_SUPERVISOR: ServiceId = 3;
    const NEW_SUPERVISOR_CREATED_AT: TimeslotIndex = 8;

    struct SupervisorTestFixture {
        service_id_reg: RegValue,
        new_supervisor_reg: RegValue,
        accumulate_host_supervisor: ServiceId,
        junior_supervisor: ServiceId,
    }

    impl Default for SupervisorTestFixture {
        fn default() -> Self {
            Self {
                service_id_reg: JUNIOR.into(),
                new_supervisor_reg: NEW_SUPERVISOR.into(),
                accumulate_host_supervisor: ACCUMULATE_HOST,
                junior_supervisor: ACCUMULATE_HOST,
            }
        }
    }

    impl SupervisorTestFixture {
        fn created_at_of(service_id: ServiceId) -> TimeslotIndex {
            match service_id {
                ACCUMULATE_HOST => 5,
                NEW_SUPERVISOR => NEW_SUPERVISOR_CREATED_AT,
                _ => 0,
            }
        }

        fn prepare_state_provider(&self) -> MockStateManager {
            let account_of = |service_id, supervisor_service_id| AccountMetadata {
                supervisor_service_id,
                supervisor_created_at: Self::created_at_of(supervisor_service_id),
                created_at: Self::created_at_of(service_id),
                ..Default::default()
            };
            MockStateManager::builder()
                .with_account(
                    ACCUMULATE_HOST,
                    account_of(ACCUMULATE_HOST, self.accumulate_host_supervisor),
                )
                .with_account(JUNIOR, account_of(JUNIOR, self.junior_supervisor))
                .with_account(NEW_SUPERVISOR, account_of(NEW_SUPERVISOR, NEW_SUPERVISOR))
        }

        async fn designate_supervisor(
            &self,
            state_provider: Arc<MockStateManager>,
            context: &mut InvocationContext<MockStateManager>,
        ) -> Result<HostCallResult, Box<dyn Error>> {
            let vm = VMStateBuilder::builder()
                .with_gas_counter(100_000)
                .with_reg(7, self.service_id_reg)
                .with_reg(8, self.new_supervisor_reg)
                .build();
            Ok(AccumulateHostFunction::<MockStateManager>::host_supervisor(
                &vm,
                state_provider,
                context,
            )
            .await?)
        }

        /// Asserts that `supervisor` gives `return_code` and changes nothing.
        async fn assert_rejected(
            &self,
            return_code: HostCallReturnCode,
        ) -> Result<(), Box<dyn Error>> {
            let state_provider = Arc::new(self.prepare_state_provider());
            let mut context = prepare_invocation_context(state_provider.clone()).await?;

            let res = self
                .designate_supervisor(state_provider, &mut context)
                .await?;

            assert_eq!(
                res,
                HostCallResult::continue_with_return_code_and_gas(return_code, SUPERVISOR_GAS)
            );
            assert_modified_services(&context, &[]);
            for service_id in [ACCUMULATE_HOST, JUNIOR] {
                assert_account_sandbox_clean(&context, service_id);
            }
            Ok(())
        }

        /// Asserts that `supervisor` records the supervisor `u` and its creation timeslot `d` for `service_id`.
        async fn assert_designated(
            &self,
            service_id: ServiceId,
            new_supervisor: ServiceId,
        ) -> Result<(), Box<dyn Error>> {
            let state_provider = Arc::new(self.prepare_state_provider());
            let mut context = prepare_invocation_context(state_provider.clone()).await?;

            let res = self
                .designate_supervisor(state_provider.clone(), &mut context)
                .await?;

            assert_eq!(
                res,
                HostCallResult::continue_with_return_code_and_gas(
                    HostCallReturnCode::OK,
                    SUPERVISOR_GAS
                )
            );
            assert_modified_services(&context, &[service_id]);
            let account_sandbox = context
                .get_mut_accumulate_x()
                .unwrap()
                .partial_state
                .accounts_sandbox
                .get_account_sandbox(state_provider, service_id)
                .await?
                .expect("Service must exist in the partial state");
            assert_eq!(
                account_sandbox.metadata.status(),
                &SandboxEntryStatus::Updated
            );
            assert_eq!(
                account_sandbox.metadata.as_ref().map(|metadata| (
                    metadata.supervisor_service_id,
                    metadata.supervisor_created_at
                )),
                Some((new_supervisor, Self::created_at_of(new_supervisor)))
            );
            Ok(())
        }
    }

    async fn prepare_invocation_context(
        state_provider: Arc<MockStateManager>,
    ) -> Result<InvocationContext<MockStateManager>, Box<dyn Error>> {
        Ok(
            InvocationContextBuilder::accumulate_context_builder_default(
                state_provider,
                ACCUMULATE_HOST,
            )
            .await?
            .build(),
        )
    }

    #[tokio::test]
    async fn test_supervisor_of_junior() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        SupervisorTestFixture::default()
            .assert_designated(JUNIOR, NEW_SUPERVISOR)
            .await?;
        // `2^64 - 1` names the accumulate host. The junior keeps its supervisor, but is still modified.
        SupervisorTestFixture {
            new_supervisor_reg: RegValue::MAX,
            ..Default::default()
        }
        .assert_designated(JUNIOR, ACCUMULATE_HOST)
        .await?;
        // Releases the junior
        SupervisorTestFixture {
            new_supervisor_reg: JUNIOR.into(),
            ..Default::default()
        }
        .assert_designated(JUNIOR, JUNIOR)
        .await
    }

    #[tokio::test]
    async fn test_supervisor_of_accumulate_host() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture_of = |accumulate_host_supervisor| SupervisorTestFixture {
            service_id_reg: RegValue::MAX,
            accumulate_host_supervisor,
            ..Default::default()
        };
        fixture_of(ACCUMULATE_HOST)
            .assert_designated(ACCUMULATE_HOST, NEW_SUPERVISOR)
            .await?;
        // A service under another supervisor may not change it
        fixture_of(NEW_SUPERVISOR)
            .assert_rejected(HostCallReturnCode::HUH)
            .await
    }

    #[tokio::test]
    async fn test_supervisor_loses_rights_after_designation() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = SupervisorTestFixture::default();
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = prepare_invocation_context(state_provider.clone()).await?;

        for expected_return_code in [HostCallReturnCode::OK, HostCallReturnCode::HUH] {
            let res = fixture
                .designate_supervisor(state_provider.clone(), &mut context)
                .await?;
            assert_eq!(
                res,
                HostCallResult::continue_with_return_code_and_gas(
                    expected_return_code,
                    SUPERVISOR_GAS
                )
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_supervisor_service_not_found() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        // No service has the id 4, and `2^32 + 2` names no service even though service 2 exists
        for missing_service_reg in [4, (1 << 32) + 2] {
            SupervisorTestFixture {
                service_id_reg: missing_service_reg,
                ..Default::default()
            }
            .assert_rejected(HostCallReturnCode::WHO)
            .await?;
            SupervisorTestFixture {
                new_supervisor_reg: missing_service_reg,
                // `HUH` follows `WHO`
                junior_supervisor: JUNIOR,
                ..Default::default()
            }
            .assert_rejected(HostCallReturnCode::WHO)
            .await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_supervisor_by_other_service_returns_huh() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        SupervisorTestFixture {
            junior_supervisor: JUNIOR,
            ..Default::default()
        }
        .assert_rejected(HostCallReturnCode::HUH)
        .await
    }
}

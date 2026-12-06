use crate::{
    context::{
        partial_state::AccumulatePartialState, AccumulateHostContext, AccumulateHostContextPair,
        InvocationContext, IsAuthorizedHostContext, RefineHostContext,
    },
    host_functions::{
        general::GeneralHostFunction,
        host_function_gas_costs::*,
        test_utils::{
            InvocationContextBuilder, MockStateManager, VMStateBuilder, OFFSET_BEYOND_MEMORY,
        },
        HostCallResult, HostCallReturnCode,
    },
};
use fr_codec::prelude::*;
use fr_common::{
    constants_encoder::encode_constants_for_fetch_hostcall,
    utils::tracing::setup_tracing,
    workloads::{
        ExtrinsicInfo, RefinementContext, WorkExecutionResult, WorkItem, WorkItems, WorkPackage,
    },
    AuthHash, Balance, BeefyRoot, BlockHeaderHash, ByteEncodable, CodeHash, EntropyHash, Hash32,
    Octets, PreimagesKey, SegmentRoot, ServiceId, SignedGas, StateRoot, StorageKey, UnsignedGas,
    WorkPackageHash, HASH_SIZE, MIN_BALANCE_PER_ITEM, MIN_BASIC_BALANCE, SEGMENT_SIZE,
};
use fr_crypto::{hash, Blake2b256};
use fr_pvm_core::{
    program::types::formatted_program::FormattedProgram,
    state::{
        state_change::{HostCallVMStateChange, MemWrite},
        vm_state::VMState,
    },
};
use fr_pvm_types::{
    common::{ExportDataSegment, MemAddress, RegValue, WorkPackageImportSegments},
    constants::{INIT_ZONE_SIZE, PAGE_SIZE},
    exit_reason::ExitReason,
    invoke_args::{
        AccumulateInputs, AccumulateInvokeArgs, AccumulateOperand, DeferredTransfer,
        ExtrinsicDataMap, IsAuthorizedInvokeArgs, RefineInvokeArgs, TransferMemo,
    },
};
use fr_state::types::{AccountMetadata, AccountPreimagesEntry, AccountStorageEntry};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    error::Error,
    ops::Range,
    sync::Arc,
};

mod gas_tests {
    use super::*;

    #[test]
    fn test_gas_success() -> Result<(), Box<dyn Error>> {
        let init_gas = 100;
        let vm = VMStateBuilder::builder().with_gas_counter(init_gas).build();
        let res = GeneralHostFunction::<MockStateManager>::host_gas(&vm)?;
        let expected_remaining_gas = init_gas as RegValue - GAS_GAS;
        let expected = HostCallResult {
            exit_reason: ExitReason::Continue,
            vm_change: HostCallVMStateChange {
                gas_charge: GAS_GAS,
                r7_write: Some(expected_remaining_gas),
                r8_write: None,
                memory_write: None,
                writable_pages: None,
            },
        };
        assert_eq!(res, expected);
        Ok(())
    }

    #[test]
    fn test_gas_oog_consumes_remaining_gas() -> Result<(), Box<dyn Error>> {
        let init_gas = GAS_GAS as SignedGas - 1;
        let vm = VMStateBuilder::builder().with_gas_counter(init_gas).build();
        let res = GeneralHostFunction::<MockStateManager>::host_gas(&vm)?;
        let expected = HostCallResult {
            exit_reason: ExitReason::OutOfGas,
            vm_change: HostCallVMStateChange {
                gas_charge: init_gas as UnsignedGas,
                r7_write: None,
                r8_write: None,
                memory_write: None,
                writable_pages: None,
            },
        };
        assert_eq!(res, expected);
        Ok(())
    }
}

mod unknown_tests {
    use super::*;
    use crate::host_functions::host_unknown;

    #[test]
    fn test_unknown_host_call_returns_what() -> Result<(), Box<dyn Error>> {
        let vm = VMStateBuilder::builder().with_gas_counter(100_000).build();
        let res = host_unknown(&vm)?;
        assert_eq!(
            res,
            HostCallResult::continue_with_return_code_and_gas(
                HostCallReturnCode::WHAT,
                UNKNOWN_HOST_CALL_GAS
            )
        );
        Ok(())
    }

    #[test]
    fn test_unknown_host_call_oog_consumes_remaining_gas() -> Result<(), Box<dyn Error>> {
        let init_gas = UNKNOWN_HOST_CALL_GAS as SignedGas - 1;
        let vm = VMStateBuilder::builder().with_gas_counter(init_gas).build();
        let res = host_unknown(&vm)?;
        let expected = HostCallResult {
            exit_reason: ExitReason::OutOfGas,
            vm_change: HostCallVMStateChange {
                gas_charge: init_gas as UnsignedGas,
                ..Default::default()
            },
        };
        assert_eq!(res, expected);
        Ok(())
    }
}

mod grow_heap_tests {
    use super::*;

    /// Standard program with one page of read-only data and one page of stack.
    fn program() -> FormattedProgram {
        FormattedProgram {
            static_size: PAGE_SIZE as u32,
            heap_size: 0,
            extra_heap_pages: 0,
            stack_size: PAGE_SIZE as u32,
            static_data: vec![0; PAGE_SIZE],
            heap_data: vec![],
            code_size: 0,
            code: vec![],
        }
    }

    /// VM whose RW data region holds two writable pages from `a`.
    fn vm_with_two_rw_data_pages(
        requested_end_page: usize,
        gas_counter: SignedGas,
    ) -> Result<VMState, Box<dyn Error>> {
        let rw_data_first_page = program().rw_data_first_page();
        let rw_data_start = (rw_data_first_page * PAGE_SIZE) as MemAddress;
        Ok(VMStateBuilder::builder()
            .with_empty_mem()
            .with_mem_writable_range(rw_data_start..rw_data_start + 2 * PAGE_SIZE as MemAddress)?
            .with_reg(7, requested_end_page as RegValue)
            .with_gas_counter(gas_counter)
            .build())
    }

    fn result_keeping_rw_data_region(rw_data_end_page: usize) -> HostCallResult {
        HostCallResult {
            exit_reason: ExitReason::Continue,
            vm_change: HostCallVMStateChange {
                gas_charge: GROW_HEAP_BASE_GAS,
                r7_write: Some(rw_data_end_page as RegValue),
                ..Default::default()
            },
        }
    }

    #[test]
    fn test_grow_heap_rw_data_region_bounds() {
        // a = (2 Z_Z + Z_Z) / Z_P and b = (2^32 - 3 Z_Z - Z_I - Z_Z) / Z_P
        assert_eq!(program().rw_data_first_page(), 48);
        assert_eq!(program().rw_data_page_limit(), 1_044_416);
    }

    #[test]
    fn test_grow_heap_success() -> Result<(), Box<dyn Error>> {
        let rw_data_first_page = program().rw_data_first_page();
        let requested_end_page = rw_data_first_page + 5;
        let vm = vm_with_two_rw_data_pages(requested_end_page, 1_000)?;
        let res = GeneralHostFunction::<MockStateManager>::host_grow_heap(&vm, &program())?;
        let expected = HostCallResult {
            exit_reason: ExitReason::Continue,
            vm_change: HostCallVMStateChange {
                gas_charge: GROW_HEAP_BASE_GAS + 3 * GROW_HEAP_GAS_PER_PAGE,
                r7_write: Some(requested_end_page as RegValue),
                writable_pages: Some(rw_data_first_page..requested_end_page),
                ..Default::default()
            },
        };
        assert_eq!(res, expected);
        Ok(())
    }

    #[test]
    fn test_grow_heap_keeps_region_for_request_not_above_end() -> Result<(), Box<dyn Error>> {
        let rw_data_end_page = program().rw_data_first_page() + 2;
        let vm = vm_with_two_rw_data_pages(rw_data_end_page, 1_000)?;
        let res = GeneralHostFunction::<MockStateManager>::host_grow_heap(&vm, &program())?;
        assert_eq!(res, result_keeping_rw_data_region(rw_data_end_page));
        Ok(())
    }

    #[test]
    fn test_grow_heap_keeps_region_for_request_above_limit() -> Result<(), Box<dyn Error>> {
        let rw_data_end_page = program().rw_data_first_page() + 2;
        let vm = vm_with_two_rw_data_pages(program().rw_data_page_limit() + 1, 1_000)?;
        let res = GeneralHostFunction::<MockStateManager>::host_grow_heap(&vm, &program())?;
        assert_eq!(res, result_keeping_rw_data_region(rw_data_end_page));
        Ok(())
    }

    #[test]
    fn test_grow_heap_oog_consumes_remaining_gas() -> Result<(), Box<dyn Error>> {
        let requested_end_page = program().rw_data_first_page() + 5;
        let gas = GROW_HEAP_BASE_GAS + 3 * GROW_HEAP_GAS_PER_PAGE;
        let vm = vm_with_two_rw_data_pages(requested_end_page, gas as SignedGas - 1)?;
        let res = GeneralHostFunction::<MockStateManager>::host_grow_heap(&vm, &program())?;
        let expected = HostCallResult {
            exit_reason: ExitReason::OutOfGas,
            vm_change: HostCallVMStateChange {
                gas_charge: gas - 1,
                ..Default::default()
            },
        };
        assert_eq!(res, expected);
        Ok(())
    }

    #[test]
    fn test_grow_heap_oog_without_base_gas_for_request_not_above_end() -> Result<(), Box<dyn Error>>
    {
        let rw_data_end_page = program().rw_data_first_page() + 2;
        let vm = vm_with_two_rw_data_pages(rw_data_end_page, GROW_HEAP_BASE_GAS as SignedGas - 1)?;
        let res = GeneralHostFunction::<MockStateManager>::host_grow_heap(&vm, &program())?;
        assert_eq!(res.exit_reason, ExitReason::OutOfGas);
        assert_eq!(res.vm_change.gas_charge, GROW_HEAP_BASE_GAS - 1);
        Ok(())
    }
}

mod fetch_tests {
    use super::*;

    struct RegParams {
        mem_write_offset: MemAddress,
        fetch_offset: usize,
        fetch_length: usize,
        data_id: usize,
        index_reg_11: usize,
        index_reg_12: usize,
    }

    impl Default for RegParams {
        fn default() -> Self {
            Self {
                mem_write_offset: (INIT_ZONE_SIZE + PAGE_SIZE) as MemAddress,
                fetch_offset: 5,
                fetch_length: 20,
                data_id: 0,
                index_reg_11: 0,
                index_reg_12: 0,
            }
        }
    }

    struct FetchTestFixture {
        regs: RegParams,
        chain_params_encoded: Vec<u8>,
        entropy: EntropyHash,
        auth_trace: Vec<u8>,
        extrinsics: Vec<Vec<Vec<u8>>>,
        extrinsic_data_map: ExtrinsicDataMap,
        imports: WorkPackageImportSegments,
        package: WorkPackage,
        accumulate_inputs: AccumulateInputs,
        mem_writable_range: Range<MemAddress>,
    }

    impl Default for FetchTestFixture {
        fn default() -> Self {
            let imports_segment = ExportDataSegment::try_from(vec![0xAA; SEGMENT_SIZE]).unwrap();
            let package_auth_code_hash = CodeHash::from_slice(vec![1; 32].as_slice()).unwrap();
            let package_config_blob = vec![0xBB; 100];
            let package_auth_token = vec![0xCC; 100];
            let package_refine_context = RefinementContext {
                anchor_header_hash: BlockHeaderHash::from_slice(vec![2; 32].as_slice()).unwrap(),
                anchor_timeslot: 9,
                anchor_state_root: StateRoot::from_slice(vec![3; 32].as_slice()).unwrap(),
                anchor_beefy_root: BeefyRoot::from_slice(vec![4; 32].as_slice()).unwrap(),
                lookup_anchor_header_hash: BlockHeaderHash::from_slice(vec![5; 32].as_slice())
                    .unwrap(),
                lookup_anchor_timeslot: 10,
                lookup_anchor_state_root: StateRoot::from_slice(vec![6; 32].as_slice()).unwrap(),
                prerequisite_work_packages: BTreeSet::new(),
            };

            // Extrinsics: 1 xt per work-item / 3 work-items
            let extrinsics = vec![
                vec![vec![0xAA; 100]],
                vec![vec![0xBB; 100]],
                vec![vec![0xCC; 100]],
            ];
            let extrinsic_data_map =
                ExtrinsicDataMap::from_iter(extrinsics.clone().into_iter().flatten().map(|xt| {
                    (
                        ExtrinsicInfo {
                            blob_hash: hash::<Blake2b256>(xt.as_slice()).unwrap(),
                            blob_length: xt.len() as u32,
                        },
                        xt,
                    )
                }));

            let work_items_in_package = 3;
            let imports_per_item = 1_024;
            let work_items = WorkItems::try_from(vec![
                WorkItem {
                    service_id: 0,
                    service_code_hash: CodeHash::from_slice(vec![6; 32].as_slice()).unwrap(),
                    payload_blob: Octets::from_vec(vec![0xDD; 100]),
                    extrinsic_data_info: vec![ExtrinsicInfo {
                        blob_hash: hash::<Blake2b256>(extrinsics[0][0].as_slice()).unwrap(),
                        blob_length: extrinsics[0][0].len() as u32,
                    }],
                    ..Default::default()
                },
                WorkItem {
                    service_id: 1,
                    service_code_hash: CodeHash::from_slice(vec![7; 32].as_slice()).unwrap(),
                    payload_blob: Octets::from_vec(vec![0xEE; 100]),
                    extrinsic_data_info: vec![ExtrinsicInfo {
                        blob_hash: hash::<Blake2b256>(extrinsics[1][0].as_slice()).unwrap(),
                        blob_length: extrinsics[1][0].len() as u32,
                    }],
                    ..Default::default()
                },
                WorkItem {
                    service_id: 2,
                    service_code_hash: CodeHash::from_slice(vec![8; 32].as_slice()).unwrap(),
                    payload_blob: Octets::from_vec(vec![0xFF; 100]),
                    extrinsic_data_info: vec![ExtrinsicInfo {
                        blob_hash: hash::<Blake2b256>(extrinsics[2][0].as_slice()).unwrap(),
                        blob_length: extrinsics[2][0].len() as u32,
                    }],
                    ..Default::default()
                },
            ])
            .unwrap();

            let package = WorkPackage {
                authorizer_service_id: ServiceId::MAX,
                auth_code_hash: package_auth_code_hash,
                context: package_refine_context,
                auth_token: Octets::from_vec(package_auth_token),
                config_blob: Octets::from_vec(package_config_blob),
                work_items,
            };

            let deferred_transfers = vec![DeferredTransfer {
                from: 0,
                to: 1,
                credits_supervisor_balance: true,
                amount: 333,
                memo: TransferMemo::from_hex("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap(),
                gas_limit: 10,
            }];
            let accumulate_operands = vec![AccumulateOperand {
                work_package_hash: WorkPackageHash::from_slice(vec![9; 32].as_slice()).unwrap(),
                segment_root: SegmentRoot::default(),
                authorizer_hash: AuthHash::default(),
                work_item_payload_hash: Hash32::default(),
                accumulate_gas_limit: 100,
                refine_result: WorkExecutionResult::Output(Octets::from_vec(vec![])),
                auth_trace: vec![],
            }];

            let regs = RegParams::default();
            let mem_writable_range =
                regs.mem_write_offset..regs.mem_write_offset + regs.fetch_length as MemAddress;
            Self {
                regs,
                chain_params_encoded: encode_constants_for_fetch_hostcall().unwrap(),
                entropy: EntropyHash::from_slice(vec![10; 32].as_slice()).unwrap(),
                auth_trace: vec![0; 100],
                extrinsics,
                extrinsic_data_map,
                imports: vec![vec![imports_segment; imports_per_item]; work_items_in_package],
                package,
                accumulate_inputs: AccumulateInputs::new(deferred_transfers, accumulate_operands),
                mem_writable_range,
            }
        }
    }

    impl FetchTestFixture {
        /// Gas usage `g` of `fetch` for the data id `r10` and the size `r9`.
        fn gas(&self) -> UnsignedGas {
            fetch_gas(
                self.regs.data_id as RegValue,
                self.regs.fetch_length as RegValue,
            )
        }

        fn from_data_id(data_id: usize) -> Self {
            Self {
                regs: RegParams {
                    data_id,
                    ..Default::default()
                },
                ..Default::default()
            }
        }

        fn prepare_vm_builder(&self) -> Result<VMStateBuilder, Box<dyn Error>> {
            VMStateBuilder::builder()
                .with_pc(0)
                .with_gas_counter(100_000)
                .with_reg(7, self.regs.mem_write_offset)
                .with_reg(8, self.regs.fetch_offset as RegValue)
                .with_reg(9, self.regs.fetch_length as RegValue)
                .with_reg(10, self.regs.data_id as RegValue)
                .with_reg(11, self.regs.index_reg_11 as RegValue)
                .with_reg(12, self.regs.index_reg_12 as RegValue)
                .with_empty_mem()
                .with_mem_writable_range(self.mem_writable_range.clone())
        }

        fn prepare_is_authorized_invocation_context(
            &self,
        ) -> Result<InvocationContext<MockStateManager>, Box<dyn Error>> {
            Ok(InvocationContext::X_I(IsAuthorizedHostContext {
                invoke_args: IsAuthorizedInvokeArgs {
                    package: self.package.clone(),
                    core_idx: 1,
                },
            }))
        }

        fn prepare_refine_invocation_context(
            &self,
        ) -> Result<InvocationContext<MockStateManager>, Box<dyn Error>> {
            Ok(InvocationContext::X_R(RefineHostContext {
                pvm_instances: HashMap::new(),
                program_modules: HashMap::new(),
                export_segments: Vec::new(),
                refine_entropy: self.entropy.clone(),
                invoke_args: RefineInvokeArgs {
                    core_idx: 1,
                    item_idx: 2,
                    package: self.package.clone(),
                    auth_trace: self.auth_trace.clone(),
                    import_segments: self.imports.clone(),
                    export_segments_offset: 0,
                    extrinsic_data_map: self.extrinsic_data_map.clone(),
                },
            }))
        }

        fn prepare_accumulate_invocation_context(
            &self,
        ) -> Result<InvocationContext<MockStateManager>, Box<dyn Error>> {
            let context = AccumulateHostContext {
                accumulate_host: 0,
                partial_state: AccumulatePartialState::default(),
                modified_service_ids: BTreeSet::new(),
                next_new_service_id: 0,
                deferred_transfers: vec![],
                yielded_accumulate_hash: None,
                provided_preimages: HashSet::new(),
                invoke_args: AccumulateInvokeArgs {
                    inputs: self.accumulate_inputs.clone(),
                    ..Default::default()
                },
                curr_entropy: self.entropy.clone(),
            };
            Ok(InvocationContext::X_A(AccumulateHostContextPair {
                x: Box::new(context.clone()),
                y: Box::new(context),
            }))
        }

        fn host_call_result_successful(&self, data: Vec<u8>) -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Continue,
                vm_change: HostCallVMStateChange {
                    gas_charge: self.gas(),
                    r7_write: Some(data.len() as RegValue),
                    r8_write: None,
                    memory_write: Some(MemWrite::new(
                        self.regs.mem_write_offset,
                        data[self.regs.fetch_offset
                            ..self.regs.fetch_offset + self.regs.fetch_length]
                            .to_vec(),
                    )),
                    writable_pages: None,
                },
            }
        }

        fn host_call_result_panic(&self) -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Panic,
                vm_change: HostCallVMStateChange {
                    gas_charge: self.gas(),
                    r7_write: None,
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }

        fn host_call_result_none(&self) -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Continue,
                vm_change: HostCallVMStateChange {
                    gas_charge: self.gas(),
                    r7_write: Some(HostCallReturnCode::NONE as RegValue),
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }
    }

    mod is_authorized {
        use super::*;

        #[tokio::test]
        async fn test_fetch_is_authorized_id_0() -> Result<(), Box<dyn Error>> {
            let fixture = FetchTestFixture::from_data_id(0);
            let vm = fixture.prepare_vm_builder()?.build();
            let mut context = fixture.prepare_is_authorized_invocation_context()?;

            // Check host-call result
            let res = GeneralHostFunction::<MockStateManager>::host_fetch(&vm, &mut context)?;
            assert_eq!(
                res,
                fixture.host_call_result_successful(fixture.chain_params_encoded.clone())
            );
            Ok(())
        }

        #[tokio::test]
        async fn test_fetch_is_authorized_id_7() -> Result<(), Box<dyn Error>> {
            let fixture = FetchTestFixture::from_data_id(7);
            let vm = fixture.prepare_vm_builder()?.build();
            let mut context = fixture.prepare_is_authorized_invocation_context()?;

            // Check host-call result
            let res = GeneralHostFunction::<MockStateManager>::host_fetch(&vm, &mut context)?;
            assert_eq!(
                res,
                fixture.host_call_result_successful(fixture.package.encode()?)
            );
            Ok(())
        }

        #[tokio::test]
        async fn test_fetch_is_authorized_id_8() -> Result<(), Box<dyn Error>> {
            let fixture = FetchTestFixture::from_data_id(8);
            let vm = fixture.prepare_vm_builder()?.build();
            let mut context = fixture.prepare_is_authorized_invocation_context()?;

            // Check host-call result
            let res = GeneralHostFunction::<MockStateManager>::host_fetch(&vm, &mut context)?;
            assert_eq!(
                res,
                fixture.host_call_result_successful(fixture.package.config_blob.clone().into_vec())
            );
            Ok(())
        }

        #[tokio::test]
        async fn test_fetch_is_authorized_id_9() -> Result<(), Box<dyn Error>> {
            let fixture = FetchTestFixture::from_data_id(9);
            let vm = fixture.prepare_vm_builder()?.build();
            let mut context = fixture.prepare_is_authorized_invocation_context()?;

            // Check host-call result
            let res = GeneralHostFunction::<MockStateManager>::host_fetch(&vm, &mut context)?;
            assert_eq!(
                res,
                fixture.host_call_result_successful(fixture.package.auth_token.to_vec())
            );
            Ok(())
        }

        #[tokio::test]
        async fn test_fetch_is_authorized_id_10() -> Result<(), Box<dyn Error>> {
            let fixture = FetchTestFixture::from_data_id(10);
            let vm = fixture.prepare_vm_builder()?.build();
            let mut context = fixture.prepare_is_authorized_invocation_context()?;

            // Check host-call result
            let res = GeneralHostFunction::<MockStateManager>::host_fetch(&vm, &mut context)?;
            assert_eq!(
                res,
                fixture.host_call_result_successful(fixture.package.context.encode()?)
            );
            Ok(())
        }

        #[tokio::test]
        async fn test_fetch_is_authorized_id_11() -> Result<(), Box<dyn Error>> {
            let fixture = FetchTestFixture::from_data_id(11);
            let vm = fixture.prepare_vm_builder()?.build();
            let mut context = fixture.prepare_is_authorized_invocation_context()?;

            // Check host-call result
            let res = GeneralHostFunction::<MockStateManager>::host_fetch(&vm, &mut context)?;
            let mut buf = vec![];
            for work_item in &fixture.package.work_items {
                buf.push(work_item.encode_for_fetch_hostcall()?)
            }
            let all_work_items_encoded = buf.encode()?;
            assert_eq!(
                res,
                fixture.host_call_result_successful(all_work_items_encoded)
            );
            Ok(())
        }

        #[tokio::test]
        async fn test_fetch_is_authorized_id_12() -> Result<(), Box<dyn Error>> {
            let mut fixture = FetchTestFixture::from_data_id(12);
            let work_item_idx = 1;
            fixture.regs.index_reg_11 = work_item_idx;
            let vm = fixture.prepare_vm_builder()?.build();
            let mut context = fixture.prepare_is_authorized_invocation_context()?;

            // Check host-call result
            let res = GeneralHostFunction::<MockStateManager>::host_fetch(&vm, &mut context)?;
            let work_item_encoded = fixture.package.work_items[work_item_idx]
                .clone()
                .encode_for_fetch_hostcall()?;
            assert_eq!(res, fixture.host_call_result_successful(work_item_encoded));
            Ok(())
        }

        #[tokio::test]
        async fn test_fetch_is_authorized_id_12_out_of_range() -> Result<(), Box<dyn Error>> {
            let mut fixture = FetchTestFixture::from_data_id(12);
            let work_item_idx = 3; // work item index out of range
            fixture.regs.index_reg_11 = work_item_idx;
            let vm = fixture.prepare_vm_builder()?.build();
            let mut context = fixture.prepare_is_authorized_invocation_context()?;

            // Check host-call result
            let res = GeneralHostFunction::<MockStateManager>::host_fetch(&vm, &mut context)?;
            assert_eq!(res, fixture.host_call_result_none());
            Ok(())
        }

        #[tokio::test]
        async fn test_fetch_is_authorized_id_13() -> Result<(), Box<dyn Error>> {
            let mut fixture = FetchTestFixture::from_data_id(13);
            let work_item_idx = 1;
            fixture.regs.index_reg_11 = work_item_idx;
            let vm = fixture.prepare_vm_builder()?.build();
            let mut context = fixture.prepare_is_authorized_invocation_context()?;

            // Check host-call result
            let res = GeneralHostFunction::<MockStateManager>::host_fetch(&vm, &mut context)?;
            assert_eq!(
                res,
                fixture.host_call_result_successful(
                    fixture.package.work_items[work_item_idx]
                        .payload_blob
                        .to_vec()
                )
            );
            Ok(())
        }

        #[tokio::test]
        async fn test_fetch_is_authorized_invalid_data_id() -> Result<(), Box<dyn Error>> {
            let fixture = FetchTestFixture::from_data_id(14); // Invalid data id for `is_authorized`
            let vm = fixture.prepare_vm_builder()?.build();
            let mut context = fixture.prepare_is_authorized_invocation_context()?;

            // Check host-call result
            let res = GeneralHostFunction::<MockStateManager>::host_fetch(&vm, &mut context)?;
            assert_eq!(res, fixture.host_call_result_none());
            Ok(())
        }
    }

    mod refine {
        use super::*;

        #[tokio::test]
        async fn test_fetch_refine_id_0() -> Result<(), Box<dyn Error>> {
            let fixture = FetchTestFixture::from_data_id(0);
            let vm = fixture.prepare_vm_builder()?.build();
            let mut context = fixture.prepare_refine_invocation_context()?;

            // Check host-call result
            let res = GeneralHostFunction::<MockStateManager>::host_fetch(&vm, &mut context)?;
            assert_eq!(
                res,
                fixture.host_call_result_successful(fixture.chain_params_encoded.clone())
            );
            Ok(())
        }

        #[tokio::test]
        async fn test_fetch_refine_id_1() -> Result<(), Box<dyn Error>> {
            let fixture = FetchTestFixture::from_data_id(1);
            let vm = fixture.prepare_vm_builder()?.build();
            let mut context = fixture.prepare_refine_invocation_context()?;

            // Check host-call result
            let res = GeneralHostFunction::<MockStateManager>::host_fetch(&vm, &mut context)?;
            assert_eq!(
                res,
                fixture.host_call_result_successful(fixture.entropy.to_vec())
            );
            Ok(())
        }

        #[tokio::test]
        async fn test_fetch_refine_id_2() -> Result<(), Box<dyn Error>> {
            let fixture = FetchTestFixture::from_data_id(2);
            let vm = fixture.prepare_vm_builder()?.build();
            let mut context = fixture.prepare_refine_invocation_context()?;

            // Check host-call result
            let res = GeneralHostFunction::<MockStateManager>::host_fetch(&vm, &mut context)?;
            assert_eq!(
                res,
                fixture.host_call_result_successful(fixture.auth_trace.clone())
            );
            Ok(())
        }

        #[tokio::test]
        async fn test_fetch_refine_id_3() -> Result<(), Box<dyn Error>> {
            let mut fixture = FetchTestFixture::from_data_id(3);
            let item_idx = 1;
            let xt_idx = 0;
            fixture.regs.index_reg_11 = item_idx;
            fixture.regs.index_reg_12 = xt_idx;

            let vm = fixture.prepare_vm_builder()?.build();
            let mut context = fixture.prepare_refine_invocation_context()?;

            // Check host-call result
            let res = GeneralHostFunction::<MockStateManager>::host_fetch(&vm, &mut context)?;
            assert_eq!(
                res,
                fixture.host_call_result_successful(fixture.extrinsics[item_idx][xt_idx].clone())
            );
            Ok(())
        }

        #[tokio::test]
        async fn test_fetch_refine_id_3_out_of_range() -> Result<(), Box<dyn Error>> {
            let mut fixture = FetchTestFixture::from_data_id(3);
            let item_idx = 1;
            let xt_idx = 2; // Xt index out of range
            fixture.regs.index_reg_11 = item_idx;
            fixture.regs.index_reg_12 = xt_idx;

            let vm = fixture.prepare_vm_builder()?.build();
            let mut context = fixture.prepare_refine_invocation_context()?;

            // Check host-call result
            let res = GeneralHostFunction::<MockStateManager>::host_fetch(&vm, &mut context)?;
            assert_eq!(res, fixture.host_call_result_none());
            Ok(())
        }

        #[tokio::test]
        async fn test_fetch_refine_id_4() -> Result<(), Box<dyn Error>> {
            let mut fixture = FetchTestFixture::from_data_id(4);
            let xt_idx = 0;
            fixture.regs.index_reg_11 = xt_idx;

            let vm = fixture.prepare_vm_builder()?.build();
            let mut context = fixture.prepare_refine_invocation_context()?;
            let item_idx = context.get_refine_x().unwrap().invoke_args.item_idx;

            // Check host-call result
            let res = GeneralHostFunction::<MockStateManager>::host_fetch(&vm, &mut context)?;
            assert_eq!(
                res,
                fixture.host_call_result_successful(fixture.extrinsics[item_idx][xt_idx].clone())
            );
            Ok(())
        }

        #[tokio::test]
        async fn test_fetch_refine_id_5() -> Result<(), Box<dyn Error>> {
            let mut fixture = FetchTestFixture::from_data_id(5);
            let item_idx = 1;
            let segment_idx = 1_023;
            fixture.regs.index_reg_11 = item_idx;
            fixture.regs.index_reg_12 = segment_idx;

            let vm = fixture.prepare_vm_builder()?.build();
            let mut context = fixture.prepare_refine_invocation_context()?;

            // Check host-call result
            let res = GeneralHostFunction::<MockStateManager>::host_fetch(&vm, &mut context)?;
            assert_eq!(
                res,
                fixture.host_call_result_successful(
                    fixture.imports[item_idx][segment_idx].clone().into()
                )
            );
            Ok(())
        }

        #[tokio::test]
        async fn test_fetch_refine_id_5_out_of_range() -> Result<(), Box<dyn Error>> {
            let mut fixture = FetchTestFixture::from_data_id(5);
            let item_idx = 4; // work-item index out of range
            let segment_idx = 1_023;
            fixture.regs.index_reg_11 = item_idx;
            fixture.regs.index_reg_12 = segment_idx;

            let vm = fixture.prepare_vm_builder()?.build();
            let mut context = fixture.prepare_refine_invocation_context()?;

            // Check host-call result
            let res = GeneralHostFunction::<MockStateManager>::host_fetch(&vm, &mut context)?;
            assert_eq!(res, fixture.host_call_result_none());
            Ok(())
        }

        #[tokio::test]
        async fn test_fetch_refine_id_6() -> Result<(), Box<dyn Error>> {
            let mut fixture = FetchTestFixture::from_data_id(6);
            let segment_idx = 1_023;
            fixture.regs.index_reg_11 = segment_idx;

            let vm = fixture.prepare_vm_builder()?.build();
            let mut context = fixture.prepare_refine_invocation_context()?;
            let item_idx = context.get_refine_x().unwrap().invoke_args.item_idx;

            // Check host-call result
            let res = GeneralHostFunction::<MockStateManager>::host_fetch(&vm, &mut context)?;
            assert_eq!(
                res,
                fixture.host_call_result_successful(
                    fixture.imports[item_idx][segment_idx].clone().into()
                )
            );
            Ok(())
        }

        #[tokio::test]
        async fn test_fetch_refine_id_7() -> Result<(), Box<dyn Error>> {
            let fixture = FetchTestFixture::from_data_id(7);
            let vm = fixture.prepare_vm_builder()?.build();
            let mut context = fixture.prepare_refine_invocation_context()?;

            // Check host-call result
            let res = GeneralHostFunction::<MockStateManager>::host_fetch(&vm, &mut context)?;
            assert_eq!(
                res,
                fixture.host_call_result_successful(fixture.package.encode()?)
            );
            Ok(())
        }

        #[tokio::test]
        async fn test_fetch_refine_id_8() -> Result<(), Box<dyn Error>> {
            let fixture = FetchTestFixture::from_data_id(8);
            let vm = fixture.prepare_vm_builder()?.build();
            let mut context = fixture.prepare_refine_invocation_context()?;

            // Check host-call result
            let res = GeneralHostFunction::<MockStateManager>::host_fetch(&vm, &mut context)?;
            assert_eq!(
                res,
                fixture.host_call_result_successful(fixture.package.config_blob.clone().into_vec())
            );
            Ok(())
        }

        #[tokio::test]
        async fn test_fetch_refine_id_9() -> Result<(), Box<dyn Error>> {
            let fixture = FetchTestFixture::from_data_id(9);
            let vm = fixture.prepare_vm_builder()?.build();
            let mut context = fixture.prepare_refine_invocation_context()?;

            // Check host-call result
            let res = GeneralHostFunction::<MockStateManager>::host_fetch(&vm, &mut context)?;
            assert_eq!(
                res,
                fixture.host_call_result_successful(fixture.package.auth_token.to_vec())
            );
            Ok(())
        }

        #[tokio::test]
        async fn test_fetch_refine_id_10() -> Result<(), Box<dyn Error>> {
            let fixture = FetchTestFixture::from_data_id(10);
            let vm = fixture.prepare_vm_builder()?.build();
            let mut context = fixture.prepare_refine_invocation_context()?;

            // Check host-call result
            let res = GeneralHostFunction::<MockStateManager>::host_fetch(&vm, &mut context)?;
            assert_eq!(
                res,
                fixture.host_call_result_successful(fixture.package.context.encode()?)
            );
            Ok(())
        }

        #[tokio::test]
        async fn test_fetch_refine_id_11() -> Result<(), Box<dyn Error>> {
            let fixture = FetchTestFixture::from_data_id(11);
            let vm = fixture.prepare_vm_builder()?.build();
            let mut context = fixture.prepare_refine_invocation_context()?;

            // Check host-call result
            let res = GeneralHostFunction::<MockStateManager>::host_fetch(&vm, &mut context)?;
            let mut buf = vec![];
            for work_item in &fixture.package.work_items {
                buf.push(work_item.encode_for_fetch_hostcall()?)
            }
            let all_work_items_encoded = buf.encode()?;
            assert_eq!(
                res,
                fixture.host_call_result_successful(all_work_items_encoded)
            );
            Ok(())
        }

        #[tokio::test]
        async fn test_fetch_refine_id_12() -> Result<(), Box<dyn Error>> {
            let mut fixture = FetchTestFixture::from_data_id(12);
            let work_item_idx = 1;
            fixture.regs.index_reg_11 = work_item_idx;
            let vm = fixture.prepare_vm_builder()?.build();
            let mut context = fixture.prepare_refine_invocation_context()?;

            // Check host-call result
            let res = GeneralHostFunction::<MockStateManager>::host_fetch(&vm, &mut context)?;
            let work_item_encoded = fixture.package.work_items[work_item_idx]
                .clone()
                .encode_for_fetch_hostcall()?;
            assert_eq!(res, fixture.host_call_result_successful(work_item_encoded));
            Ok(())
        }

        #[tokio::test]
        async fn test_fetch_refine_id_13() -> Result<(), Box<dyn Error>> {
            let mut fixture = FetchTestFixture::from_data_id(13);
            let work_item_idx = 1;
            fixture.regs.index_reg_11 = work_item_idx;
            let vm = fixture.prepare_vm_builder()?.build();
            let mut context = fixture.prepare_refine_invocation_context()?;

            // Check host-call result
            let res = GeneralHostFunction::<MockStateManager>::host_fetch(&vm, &mut context)?;
            assert_eq!(
                res,
                fixture.host_call_result_successful(
                    fixture.package.work_items[work_item_idx]
                        .payload_blob
                        .to_vec()
                )
            );
            Ok(())
        }

        #[tokio::test]
        async fn test_fetch_refine_invalid_data_id() -> Result<(), Box<dyn Error>> {
            let fixture = FetchTestFixture::from_data_id(14); // Invalid data id for `refine`
            let vm = fixture.prepare_vm_builder()?.build();
            let mut context = fixture.prepare_refine_invocation_context()?;

            // Check host-call result
            let res = GeneralHostFunction::<MockStateManager>::host_fetch(&vm, &mut context)?;
            assert_eq!(res, fixture.host_call_result_none());
            Ok(())
        }
    }

    mod accumulate {
        use super::*;

        #[tokio::test]
        async fn test_fetch_accumulate_id_0() -> Result<(), Box<dyn Error>> {
            let fixture = FetchTestFixture::from_data_id(0);
            let vm = fixture.prepare_vm_builder()?.build();
            let mut context = fixture.prepare_accumulate_invocation_context()?;

            // Check host-call result
            let res = GeneralHostFunction::<MockStateManager>::host_fetch(&vm, &mut context)?;
            assert_eq!(
                res,
                fixture.host_call_result_successful(fixture.chain_params_encoded.clone())
            );
            Ok(())
        }

        #[tokio::test]
        async fn test_fetch_accumulate_id_1() -> Result<(), Box<dyn Error>> {
            let fixture = FetchTestFixture::from_data_id(1);
            let vm = fixture.prepare_vm_builder()?.build();
            let mut context = fixture.prepare_accumulate_invocation_context()?;

            // Check host-call result
            let res = GeneralHostFunction::<MockStateManager>::host_fetch(&vm, &mut context)?;
            assert_eq!(
                res,
                fixture.host_call_result_successful(fixture.entropy.to_vec())
            );
            Ok(())
        }

        #[tokio::test]
        async fn test_fetch_accumulate_id_14() -> Result<(), Box<dyn Error>> {
            let fixture = FetchTestFixture::from_data_id(14);
            let vm = fixture.prepare_vm_builder()?.build();
            let mut context = fixture.prepare_accumulate_invocation_context()?;

            // Check host-call result
            let res = GeneralHostFunction::<MockStateManager>::host_fetch(&vm, &mut context)?;
            assert_eq!(
                res,
                fixture.host_call_result_successful(fixture.accumulate_inputs.inputs().encode()?)
            );
            Ok(())
        }

        #[tokio::test]
        async fn test_fetch_accumulate_id_15() -> Result<(), Box<dyn Error>> {
            let mut fixture = FetchTestFixture::from_data_id(15);
            let acc_input_idx = 0;
            fixture.regs.index_reg_11 = acc_input_idx;
            let vm = fixture.prepare_vm_builder()?.build();
            let mut context = fixture.prepare_accumulate_invocation_context()?;

            // Check host-call result
            let res = GeneralHostFunction::<MockStateManager>::host_fetch(&vm, &mut context)?;
            assert_eq!(
                res,
                fixture.host_call_result_successful(
                    fixture.accumulate_inputs.inputs()[acc_input_idx].encode()?
                )
            );
            Ok(())
        }

        #[tokio::test]
        async fn test_fetch_accumulate_id_15_out_of_range() -> Result<(), Box<dyn Error>> {
            let mut fixture = FetchTestFixture::from_data_id(15);
            let acc_input_idx = 5; // Accumulate input out of range
            fixture.regs.index_reg_11 = acc_input_idx;
            let vm = fixture.prepare_vm_builder()?.build();
            let mut context = fixture.prepare_accumulate_invocation_context()?;

            // Check host-call result
            let res = GeneralHostFunction::<MockStateManager>::host_fetch(&vm, &mut context)?;
            assert_eq!(res, fixture.host_call_result_none());
            Ok(())
        }

        #[tokio::test]
        async fn test_fetch_accumulate_invalid_data_id() -> Result<(), Box<dyn Error>> {
            let fixture = FetchTestFixture::from_data_id(2); // Invalid data id for `accumulate`
            let vm = fixture.prepare_vm_builder()?.build();
            let mut context = fixture.prepare_accumulate_invocation_context()?;

            // Check host-call result
            let res = GeneralHostFunction::<MockStateManager>::host_fetch(&vm, &mut context)?;
            assert_eq!(res, fixture.host_call_result_none());
            Ok(())
        }
    }

    // General failure case
    #[tokio::test]
    async fn test_fetch_mem_not_writable() -> Result<(), Box<dyn Error>> {
        let fixture = FetchTestFixture::from_data_id(9);
        // Overwrite mem access as `ReadOnly`
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_writable_range.clone())?
            .build();
        let mut context = fixture.prepare_is_authorized_invocation_context()?;

        // Check host-call result
        let res = GeneralHostFunction::<MockStateManager>::host_fetch(&vm, &mut context)?;
        assert_eq!(res, fixture.host_call_result_panic());
        Ok(())
    }

    #[tokio::test]
    async fn test_fetch_empty_range_at_offset_beyond_memory() -> Result<(), Box<dyn Error>> {
        let mut fixture = FetchTestFixture::from_data_id(0);
        fixture.regs.fetch_length = 0;
        let vm = fixture
            .prepare_vm_builder()?
            .with_reg(7, OFFSET_BEYOND_MEMORY)
            .build();
        let mut context = fixture.prepare_is_authorized_invocation_context()?;

        let res = GeneralHostFunction::<MockStateManager>::host_fetch(&vm, &mut context)?;
        assert_eq!(res.exit_reason, ExitReason::Continue);
        assert_eq!(
            res.vm_change.r7_write,
            Some(fixture.chain_params_encoded.len() as RegValue)
        );
        Ok(())
    }
}

mod lookup_tests {
    use super::*;

    struct LookupTestFixture {
        accumulate_host: ServiceId,
        other_service_id: ServiceId,
        preimages_key_mem_offset: MemAddress,
        preimages_read_offset: usize,
        preimages_read_size: usize,
        preimages_key: PreimagesKey,
        preimages_data: Vec<u8>,
        preimages_data_len: usize,
        mem_write_offset: MemAddress,
        mem_readable_range: Range<MemAddress>,
        mem_writable_range: Range<MemAddress>,
    }

    impl Default for LookupTestFixture {
        fn default() -> Self {
            let preimages_key_mem_offset = (INIT_ZONE_SIZE + PAGE_SIZE) as MemAddress;
            let preimages_read_size = 5;
            let preimages_data = vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
            let preimages_data_len = preimages_data.len();
            let mem_write_offset = (INIT_ZONE_SIZE + 2 * PAGE_SIZE) as MemAddress;
            let mem_readable_range =
                preimages_key_mem_offset..preimages_key_mem_offset + HASH_SIZE as MemAddress;
            let mem_writable_range =
                mem_write_offset..mem_write_offset + preimages_read_size as MemAddress;
            Self {
                accumulate_host: 1,
                other_service_id: 2,
                preimages_key_mem_offset,
                preimages_read_offset: 2,
                preimages_read_size,
                preimages_key: PreimagesKey::from_hex("0x123").unwrap(),
                preimages_data,
                preimages_data_len,
                mem_write_offset,
                mem_readable_range,
                mem_writable_range,
            }
        }
    }

    impl LookupTestFixture {
        /// Gas usage `g` of `lookup` for the size `r11`.
        fn gas(&self) -> UnsignedGas {
            LOOKUP_BASE_GAS
                + memory_sized_gas(
                    LOOKUP_GAS_PER_1024_OCTETS,
                    self.preimages_read_size as RegValue,
                )
        }

        fn prepare_vm_builder(&self) -> Result<VMStateBuilder, Box<dyn Error>> {
            VMStateBuilder::builder()
                .with_pc(0)
                .with_gas_counter(100_000)
                .with_reg(8, self.preimages_key_mem_offset)
                .with_reg(9, self.mem_write_offset)
                .with_reg(10, self.preimages_read_offset as RegValue)
                .with_reg(11, self.preimages_read_size as RegValue)
                .with_mem_data(self.preimages_key_mem_offset, self.preimages_key.as_slice())
        }

        fn prepare_state_provider(
            &self,
            service_with_preimages_entry: Option<ServiceId>,
        ) -> MockStateManager {
            match service_with_preimages_entry {
                Some(service_id) => MockStateManager::builder()
                    .with_empty_account(service_id)
                    .with_preimages_entry(
                        service_id,
                        self.preimages_key.clone(),
                        AccountPreimagesEntry::new(Octets::from_vec(self.preimages_data.clone())),
                    ),
                None => MockStateManager::default(),
            }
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

        fn host_call_result_successful(&self) -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Continue,
                vm_change: HostCallVMStateChange {
                    gas_charge: self.gas(),
                    r7_write: Some(self.preimages_data_len as RegValue),
                    r8_write: None,
                    memory_write: Some(MemWrite::new(
                        self.mem_write_offset as MemAddress,
                        self.preimages_data[self.preimages_read_offset
                            ..self.preimages_read_offset + self.preimages_read_size]
                            .to_vec(),
                    )),
                    writable_pages: None,
                },
            }
        }

        fn host_call_result_none(&self) -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Continue,
                vm_change: HostCallVMStateChange {
                    gas_charge: self.gas(),
                    r7_write: Some(HostCallReturnCode::NONE as RegValue),
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }

        fn host_call_result_panic(&self) -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Panic,
                vm_change: HostCallVMStateChange {
                    gas_charge: self.gas(),
                    r7_write: None,
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }
    }

    #[tokio::test]
    async fn test_lookup_accumulate_host_successful() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = LookupTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_reg(7, fixture.accumulate_host)
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .with_mem_writable_range(fixture.mem_writable_range.clone())?
            .build();
        let state_provider =
            Arc::new(fixture.prepare_state_provider(Some(fixture.accumulate_host)));
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        let res = GeneralHostFunction::<MockStateManager>::host_lookup(
            fixture.accumulate_host,
            &vm,
            state_provider,
            &mut context,
        )
        .await?;
        assert_eq!(res, fixture.host_call_result_successful());
        Ok(())
    }

    #[tokio::test]
    async fn test_lookup_other_account_successful() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = LookupTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_reg(7, fixture.other_service_id)
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .with_mem_writable_range(fixture.mem_writable_range.clone())?
            .build();
        let state_provider =
            Arc::new(fixture.prepare_state_provider(Some(fixture.other_service_id)));
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        let res = GeneralHostFunction::<MockStateManager>::host_lookup(
            fixture.accumulate_host,
            &vm,
            state_provider,
            &mut context,
        )
        .await?;
        assert_eq!(res, fixture.host_call_result_successful());
        Ok(())
    }

    #[tokio::test]
    async fn test_lookup_service_id_out_of_range_returns_none() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = LookupTestFixture::default();
        let out_of_range_service_id = (1u64 << 32) + fixture.other_service_id as u64;
        let vm = fixture
            .prepare_vm_builder()?
            .with_reg(7, out_of_range_service_id)
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .with_mem_writable_range(fixture.mem_writable_range.clone())?
            .build();

        let state_provider =
            Arc::new(fixture.prepare_state_provider(Some(fixture.other_service_id)));
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;
        let res = GeneralHostFunction::<MockStateManager>::host_lookup(
            fixture.accumulate_host,
            &vm,
            state_provider,
            &mut context,
        )
        .await?;
        assert_eq!(res, fixture.host_call_result_none());
        Ok(())
    }

    #[tokio::test]
    async fn test_lookup_account_not_found() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = LookupTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_reg(7, fixture.other_service_id)
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .with_mem_writable_range(fixture.mem_writable_range.clone())?
            .build();
        let state_provider =
            Arc::new(fixture.prepare_state_provider(Some(fixture.accumulate_host)));
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        let res = GeneralHostFunction::<MockStateManager>::host_lookup(
            fixture.accumulate_host,
            &vm,
            state_provider,
            &mut context,
        )
        .await?;
        assert_eq!(res, fixture.host_call_result_none());
        Ok(())
    }

    #[tokio::test]
    async fn test_lookup_mem_not_readable() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = LookupTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_reg(7, fixture.accumulate_host)
            .with_mem_writable_range(fixture.mem_writable_range.clone())?
            .build();
        let state_provider =
            Arc::new(fixture.prepare_state_provider(Some(fixture.accumulate_host)));
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        let res = GeneralHostFunction::<MockStateManager>::host_lookup(
            fixture.accumulate_host,
            &vm,
            state_provider,
            &mut context,
        )
        .await?;
        assert_eq!(res, fixture.host_call_result_panic());
        Ok(())
    }

    #[tokio::test]
    async fn test_lookup_key_not_found_from_partial_state() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = LookupTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_reg(7, fixture.accumulate_host)
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .with_mem_writable_range(fixture.mem_writable_range.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider(None));
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        let res = GeneralHostFunction::<MockStateManager>::host_lookup(
            fixture.accumulate_host,
            &vm,
            state_provider,
            &mut context,
        )
        .await?;
        assert_eq!(res, fixture.host_call_result_none());
        Ok(())
    }

    #[tokio::test]
    async fn test_lookup_mem_not_writable() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = LookupTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_reg(7, fixture.accumulate_host)
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider =
            Arc::new(fixture.prepare_state_provider(Some(fixture.accumulate_host)));
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        let res = GeneralHostFunction::<MockStateManager>::host_lookup(
            fixture.accumulate_host,
            &vm,
            state_provider,
            &mut context,
        )
        .await?;
        assert_eq!(res, fixture.host_call_result_panic());
        Ok(())
    }

    #[tokio::test]
    async fn test_lookup_empty_range_at_offset_beyond_memory() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = LookupTestFixture {
            preimages_read_size: 0,
            ..Default::default()
        };
        let vm = fixture
            .prepare_vm_builder()?
            .with_reg(7, fixture.accumulate_host)
            .with_reg(9, OFFSET_BEYOND_MEMORY)
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider =
            Arc::new(fixture.prepare_state_provider(Some(fixture.accumulate_host)));
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        let res = GeneralHostFunction::<MockStateManager>::host_lookup(
            fixture.accumulate_host,
            &vm,
            state_provider,
            &mut context,
        )
        .await?;
        assert_eq!(res.exit_reason, ExitReason::Continue);
        assert_eq!(
            res.vm_change.r7_write,
            Some(fixture.preimages_data_len as RegValue)
        );
        Ok(())
    }
}

mod read_tests {
    use super::*;

    struct ReadTestFixture {
        accumulate_host: ServiceId,
        other_service_id: ServiceId,
        storage_key_mem_offset: MemAddress,
        storage_key_size: usize,
        storage_read_offset: usize,
        storage_read_size: usize,
        storage_key: StorageKey,
        storage_data: Vec<u8>,
        storage_data_len: usize,
        mem_write_offset: MemAddress,
        mem_readable_range: Range<MemAddress>,
        mem_writable_range: Range<MemAddress>,
    }

    impl Default for ReadTestFixture {
        fn default() -> Self {
            let storage_key_mem_offset = (INIT_ZONE_SIZE + 3 * PAGE_SIZE) as MemAddress;
            let storage_key_size = 3;
            let storage_data = (0..255).collect::<Vec<u8>>();
            let storage_data_len = storage_data.len();
            let storage_read_size = 30;
            let mem_write_offset = (INIT_ZONE_SIZE + 10 * PAGE_SIZE) as MemAddress;
            let mem_readable_range =
                storage_key_mem_offset..storage_key_mem_offset + storage_key_size as MemAddress;
            let mem_writable_range =
                mem_write_offset..mem_write_offset + storage_read_size as MemAddress;
            Self {
                accumulate_host: ServiceId::MAX,
                other_service_id: ServiceId::MAX - 1,
                storage_key_mem_offset,
                storage_key_size,
                storage_read_offset: 30,
                storage_read_size,
                storage_key: StorageKey::from_vec((0..storage_key_size as u8).collect::<Vec<_>>()),
                storage_data,
                storage_data_len,
                mem_write_offset,
                mem_readable_range,
                mem_writable_range,
            }
        }
    }

    impl ReadTestFixture {
        /// Gas usage `g` of `read` for the key size `r9` and the value size `r12`.
        fn gas(&self) -> UnsignedGas {
            READ_BASE_GAS
                + memory_sized_gas(
                    READ_KEY_GAS_PER_1024_OCTETS,
                    self.storage_key_size as RegValue,
                )
                + memory_sized_gas(
                    READ_VALUE_GAS_PER_1024_OCTETS,
                    self.storage_read_size as RegValue,
                )
        }

        fn prepare_vm_builder(&self) -> Result<VMStateBuilder, Box<dyn Error>> {
            Ok(VMStateBuilder::builder()
                .with_pc(0)
                .with_gas_counter(100_000)
                .with_reg(8, self.storage_key_mem_offset)
                .with_reg(9, self.storage_key_size as RegValue)
                .with_reg(10, self.mem_write_offset)
                .with_reg(11, self.storage_read_offset as RegValue)
                .with_reg(12, self.storage_read_size as RegValue))
        }

        fn prepare_state_provider(
            &self,
            service_with_storage_entry: Option<ServiceId>,
        ) -> MockStateManager {
            match service_with_storage_entry {
                Some(service_id) => MockStateManager::builder()
                    .with_empty_account(service_id)
                    .with_storage_entry(
                        service_id,
                        self.storage_key.clone(),
                        AccountStorageEntry::new(Octets::from_vec(self.storage_data.clone())),
                    ),
                None => MockStateManager::default(),
            }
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

        fn host_call_result_successful(&self) -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Continue,
                vm_change: HostCallVMStateChange {
                    gas_charge: self.gas(),
                    r7_write: Some(self.storage_data_len as RegValue),
                    r8_write: None,
                    memory_write: Some(MemWrite::new(
                        self.mem_write_offset as MemAddress,
                        self.storage_data[self.storage_read_offset
                            ..self.storage_read_offset + self.storage_read_size]
                            .to_vec(),
                    )),
                    writable_pages: None,
                },
            }
        }

        fn host_call_result_none(&self) -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Continue,
                vm_change: HostCallVMStateChange {
                    gas_charge: self.gas(),
                    r7_write: Some(HostCallReturnCode::NONE as RegValue),
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }

        fn host_call_result_panic(&self) -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Panic,
                vm_change: HostCallVMStateChange {
                    gas_charge: self.gas(),
                    r7_write: None,
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }
    }

    #[tokio::test]
    async fn test_read_accumulate_host_successful() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = ReadTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_reg(7, u64::MAX)
            .with_mem_data(
                fixture.storage_key_mem_offset,
                fixture.storage_key.as_slice(),
            )?
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .with_mem_writable_range(fixture.mem_writable_range.clone())?
            .build();

        let state_provider =
            Arc::new(fixture.prepare_state_provider(Some(fixture.accumulate_host)));
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;
        let res = GeneralHostFunction::<MockStateManager>::host_read(
            fixture.accumulate_host,
            &vm,
            state_provider,
            &mut context,
        )
        .await?;
        assert_eq!(res, fixture.host_call_result_successful());
        Ok(())
    }

    #[tokio::test]
    async fn test_read_other_account_successful() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = ReadTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_reg(7, fixture.other_service_id)
            .with_mem_data(
                fixture.storage_key_mem_offset,
                fixture.storage_key.as_slice(),
            )?
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .with_mem_writable_range(fixture.mem_writable_range.clone())?
            .build();

        let state_provider =
            Arc::new(fixture.prepare_state_provider(Some(fixture.other_service_id)));
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;
        let res = GeneralHostFunction::<MockStateManager>::host_read(
            fixture.accumulate_host,
            &vm,
            state_provider,
            &mut context,
        )
        .await?;
        assert_eq!(res, fixture.host_call_result_successful());
        Ok(())
    }

    #[tokio::test]
    async fn test_read_service_id_out_of_range_returns_none() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = ReadTestFixture::default();
        let out_of_range_service_id = (1u64 << 32) + fixture.other_service_id as u64;
        let vm = fixture
            .prepare_vm_builder()?
            .with_reg(7, out_of_range_service_id)
            .with_mem_data(
                fixture.storage_key_mem_offset,
                fixture.storage_key.as_slice(),
            )?
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .with_mem_writable_range(fixture.mem_writable_range.clone())?
            .build();

        let state_provider =
            Arc::new(fixture.prepare_state_provider(Some(fixture.other_service_id)));
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;
        let res = GeneralHostFunction::<MockStateManager>::host_read(
            fixture.accumulate_host,
            &vm,
            state_provider,
            &mut context,
        )
        .await?;
        assert_eq!(res, fixture.host_call_result_none());
        Ok(())
    }

    #[tokio::test]
    async fn test_read_account_not_found() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = ReadTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_reg(7, u64::MAX)
            .with_mem_data(
                fixture.storage_key_mem_offset,
                fixture.storage_key.as_slice(),
            )?
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .with_mem_writable_range(fixture.mem_writable_range.clone())?
            .build();

        let state_provider =
            Arc::new(fixture.prepare_state_provider(Some(fixture.other_service_id)));
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;
        let res = GeneralHostFunction::<MockStateManager>::host_read(
            fixture.accumulate_host,
            &vm,
            state_provider,
            &mut context,
        )
        .await?;
        assert_eq!(res, fixture.host_call_result_none());
        Ok(())
    }

    #[tokio::test]
    async fn test_read_mem_not_readable() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = ReadTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_reg(7, u64::MAX)
            .with_mem_data(
                fixture.storage_key_mem_offset,
                fixture.storage_key.as_slice(),
            )?
            .with_mem_writable_range(fixture.mem_writable_range.clone())?
            .build();

        let state_provider =
            Arc::new(fixture.prepare_state_provider(Some(fixture.accumulate_host)));
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;
        let res = GeneralHostFunction::<MockStateManager>::host_read(
            fixture.accumulate_host,
            &vm,
            state_provider,
            &mut context,
        )
        .await?;
        assert_eq!(res, fixture.host_call_result_panic());
        Ok(())
    }

    #[tokio::test]
    async fn test_read_mem_not_writable() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = ReadTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_reg(7, u64::MAX)
            .with_mem_data(
                fixture.storage_key_mem_offset,
                fixture.storage_key.as_slice(),
            )?
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();

        let state_provider =
            Arc::new(fixture.prepare_state_provider(Some(fixture.accumulate_host)));
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;
        let res = GeneralHostFunction::<MockStateManager>::host_read(
            fixture.accumulate_host,
            &vm,
            state_provider,
            &mut context,
        )
        .await?;
        assert_eq!(res, fixture.host_call_result_panic());
        Ok(())
    }

    #[tokio::test]
    async fn test_read_key_not_found_from_partial_state() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = ReadTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_reg(7, u64::MAX)
            .with_mem_data(
                fixture.storage_key_mem_offset,
                fixture.storage_key.as_slice(),
            )?
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .with_mem_writable_range(fixture.mem_writable_range.clone())?
            .build();

        let state_provider = Arc::new(fixture.prepare_state_provider(None));
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;
        let res = GeneralHostFunction::<MockStateManager>::host_read(
            fixture.accumulate_host,
            &vm,
            state_provider,
            &mut context,
        )
        .await?;
        assert_eq!(res, fixture.host_call_result_none());
        Ok(())
    }

    #[tokio::test]
    async fn test_read_empty_key_at_offset_beyond_memory() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        // No entry has the empty key
        let fixture = ReadTestFixture {
            storage_key_size: 0,
            ..Default::default()
        };
        let vm = fixture
            .prepare_vm_builder()?
            .with_reg(7, u64::MAX)
            .with_reg(8, OFFSET_BEYOND_MEMORY)
            .with_empty_mem()
            .with_mem_writable_range(fixture.mem_writable_range.clone())?
            .build();
        let state_provider =
            Arc::new(fixture.prepare_state_provider(Some(fixture.accumulate_host)));
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        let res = GeneralHostFunction::<MockStateManager>::host_read(
            fixture.accumulate_host,
            &vm,
            state_provider,
            &mut context,
        )
        .await?;
        assert_eq!(res, fixture.host_call_result_none());
        Ok(())
    }

    #[tokio::test]
    async fn test_read_empty_range_at_offset_beyond_memory() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = ReadTestFixture {
            storage_read_size: 0,
            ..Default::default()
        };
        let vm = fixture
            .prepare_vm_builder()?
            .with_reg(7, u64::MAX)
            .with_reg(10, OFFSET_BEYOND_MEMORY)
            .with_mem_data(
                fixture.storage_key_mem_offset,
                fixture.storage_key.as_slice(),
            )?
            .with_mem_readable_range(fixture.mem_readable_range.clone())?
            .build();
        let state_provider =
            Arc::new(fixture.prepare_state_provider(Some(fixture.accumulate_host)));
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        let res = GeneralHostFunction::<MockStateManager>::host_read(
            fixture.accumulate_host,
            &vm,
            state_provider,
            &mut context,
        )
        .await?;
        assert_eq!(res.exit_reason, ExitReason::Continue);
        assert_eq!(
            res.vm_change.r7_write,
            Some(fixture.storage_data_len as RegValue)
        );
        Ok(())
    }
}

mod write_tests {
    use super::*;

    struct WriteTestFixture {
        accumulate_host: ServiceId,
        service_id_reg: RegValue,
        written_service: ServiceId,
        written_service_supervisor: ServiceId,
        written_service_balance: Balance,
        storage_key_mem_offset: MemAddress,
        storage_key_size: usize,
        storage_data_mem_offset: MemAddress,
        storage_data_size: usize,
        storage_key: StorageKey,
        storage_data: Vec<u8>,
        prev_storage_data: Option<Vec<u8>>,
        prev_storage_data_size: usize,
        mem_readable_range_for_key: Range<MemAddress>,
        mem_readable_range_for_data: Range<MemAddress>,
    }

    impl Default for WriteTestFixture {
        fn default() -> Self {
            let storage_data = (0..PAGE_SIZE + 1)
                .map(|i| i as u8 % u8::MAX)
                .collect::<Vec<u8>>();
            let storage_key_mem_offset = (INIT_ZONE_SIZE + 3 * PAGE_SIZE) as MemAddress;
            let storage_key_size = 150;
            let storage_data_mem_offset = (INIT_ZONE_SIZE + 10 * PAGE_SIZE) as MemAddress;
            let storage_data_size = storage_data.len();
            let mem_readable_range_for_key =
                storage_key_mem_offset..storage_key_mem_offset + storage_key_size as MemAddress;
            let mem_readable_range_for_data =
                storage_data_mem_offset..storage_data_mem_offset + storage_data_size as MemAddress;
            Self {
                accumulate_host: 0,
                service_id_reg: RegValue::MAX,
                written_service: 0,
                written_service_supervisor: 5,
                written_service_balance: 10_000,
                storage_key_mem_offset,
                storage_key_size,
                storage_data_mem_offset,
                storage_data_size: PAGE_SIZE + 1,
                storage_key: StorageKey::from_vec((0..storage_key_size as u8).collect::<Vec<_>>()),
                storage_data,
                prev_storage_data: Some((0..5).collect::<Vec<u8>>()),
                prev_storage_data_size: 5,
                mem_readable_range_for_key,
                mem_readable_range_for_data,
            }
        }
    }

    struct WriteOutcome {
        result: HostCallResult,
        /// Storage entry of the written service after the host call
        storage_entry: Option<Octets>,
        modified_service_ids: BTreeSet<ServiceId>,
    }

    impl WriteTestFixture {
        /// Fixture of a write to service 2 by the accumulate host 1.
        fn with_supervisor_of_written_service(supervisor: ServiceId) -> Self {
            Self {
                accumulate_host: 1,
                service_id_reg: 2,
                written_service: 2,
                written_service_supervisor: supervisor,
                ..Default::default()
            }
        }

        /// Gas usage `g` of `write` for the key size `r9` and the value size `r11`.
        fn gas(&self) -> UnsignedGas {
            WRITE_BASE_GAS
                + memory_sized_gas(
                    WRITE_KEY_GAS_PER_1024_OCTETS,
                    self.storage_key_size as RegValue,
                )
                + memory_sized_gas(
                    WRITE_VALUE_GAS_PER_1024_OCTETS,
                    self.storage_data_size as RegValue,
                )
        }

        fn prepare_vm_builder(&self) -> Result<VMStateBuilder, Box<dyn Error>> {
            VMStateBuilder::builder()
                .with_pc(0)
                .with_gas_counter(100_000)
                .with_reg(7, self.service_id_reg)
                .with_reg(8, self.storage_key_mem_offset)
                .with_reg(9, self.storage_key_size as RegValue)
                .with_reg(10, self.storage_data_mem_offset)
                .with_reg(11, self.storage_data_size as RegValue)
                .with_mem_data(self.storage_key_mem_offset, self.storage_key.as_slice())?
                .with_mem_data(self.storage_data_mem_offset, self.storage_data.as_slice())
        }

        fn prepare_state_provider(&self) -> MockStateManager {
            let provider = MockStateManager::builder()
                .with_empty_account(self.accumulate_host)
                .with_empty_account(self.written_service_supervisor)
                .with_account(
                    self.written_service,
                    AccountMetadata {
                        supervisor_service_id: self.written_service_supervisor,
                        balance: self.written_service_balance,
                        ..Default::default()
                    },
                );
            match &self.prev_storage_data {
                Some(prev_data) => provider.with_storage_entry(
                    self.written_service,
                    self.storage_key.clone(),
                    AccountStorageEntry::new(Octets::from_vec(prev_data.clone())),
                ),
                None => provider,
            }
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

        fn host_call_result_successful(&self) -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Continue,
                vm_change: HostCallVMStateChange {
                    gas_charge: self.gas(),
                    r7_write: Some(self.prev_storage_data_size as RegValue),
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }

        fn host_call_result_successful_no_prev_entry(&self) -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Continue,
                vm_change: HostCallVMStateChange {
                    gas_charge: self.gas(),
                    r7_write: Some(HostCallReturnCode::NONE as RegValue),
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }

        fn host_call_result_panic(&self) -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Panic,
                vm_change: HostCallVMStateChange {
                    gas_charge: self.gas(),
                    r7_write: None,
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }

        fn host_call_result_full(&self) -> HostCallResult {
            self.host_call_result_with_code(HostCallReturnCode::FULL)
        }

        fn host_call_result_with_code(&self, return_code: HostCallReturnCode) -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Continue,
                vm_change: HostCallVMStateChange {
                    gas_charge: self.gas(),
                    r7_write: Some(return_code as RegValue),
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }

        async fn get_storage_entry_from_partial_state(
            &self,
            state_provider: Arc<MockStateManager>,
            context: InvocationContext<MockStateManager>,
        ) -> Result<Option<Octets>, Box<dyn Error>> {
            Ok(context
                .get_accumulate_x()
                .cloned()
                .unwrap()
                .partial_state
                .accounts_sandbox
                .get_account_storage_entry(state_provider, self.written_service, &self.storage_key)
                .await?
                .map(|e| e.value.clone()))
        }

        /// Writes the storage entry for an account with `items_footprint` and `octets_footprint`.
        /// Its gratis storage offset covers any threshold balance, so that only the footprint bounds can give `FULL`.
        /// Returns the host-call result and the storage entry after the host call.
        async fn write_with_footprints(
            &self,
            items_footprint: u32,
            octets_footprint: u64,
        ) -> Result<(HostCallResult, Option<Octets>), Box<dyn Error>> {
            let outcome = self
                .write_with_state_provider(
                    self.prepare_state_provider()
                        .with_footprints(self.written_service, items_footprint, octets_footprint)
                        .with_gratis_storage_offset(self.written_service, Balance::MAX),
                )
                .await?;
            Ok((outcome.result, outcome.storage_entry))
        }

        /// Writes the storage entry with its key and value readable.
        async fn write_with_state_provider(
            &self,
            state_provider: MockStateManager,
        ) -> Result<WriteOutcome, Box<dyn Error>> {
            let vm = self
                .prepare_vm_builder()?
                .with_mem_readable_range(self.mem_readable_range_for_key.clone())?
                .with_mem_readable_range(self.mem_readable_range_for_data.clone())?
                .build();
            let state_provider = Arc::new(state_provider);
            let mut context = self
                .prepare_invocation_context(state_provider.clone())
                .await?;

            let result = GeneralHostFunction::<MockStateManager>::host_write(
                &vm,
                state_provider.clone(),
                &mut context,
            )
            .await?;
            let modified_service_ids = context
                .get_accumulate_x()
                .unwrap()
                .modified_service_ids
                .clone();
            let storage_entry = self
                .get_storage_entry_from_partial_state(state_provider, context)
                .await?;
            Ok(WriteOutcome {
                result,
                storage_entry,
                modified_service_ids,
            })
        }
    }

    #[tokio::test]
    async fn test_write_successful() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = WriteTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_readable_range_for_key.clone())?
            .with_mem_readable_range(fixture.mem_readable_range_for_data.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        let res = GeneralHostFunction::<MockStateManager>::host_write(
            &vm,
            state_provider.clone(),
            &mut context,
        )
        .await?;
        // Check host-call result
        assert_eq!(res, fixture.host_call_result_successful());

        // Check partial state after host-call
        let storage_entry_added = fixture
            .get_storage_entry_from_partial_state(state_provider, context)
            .await?
            .expect("Storage entry should exist");
        assert_eq!(storage_entry_added.0, fixture.storage_data);
        Ok(())
    }

    #[tokio::test]
    async fn test_write_successful_no_prev_entry() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = WriteTestFixture {
            prev_storage_data: None,
            prev_storage_data_size: 0,
            ..Default::default()
        };
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_readable_range_for_key.clone())?
            .with_mem_readable_range(fixture.mem_readable_range_for_data.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        let res = GeneralHostFunction::<MockStateManager>::host_write(
            &vm,
            state_provider.clone(),
            &mut context,
        )
        .await?;
        // Check host-call result
        assert_eq!(res, fixture.host_call_result_successful_no_prev_entry());

        // Check partial state after host-call
        let storage_entry_added = fixture
            .get_storage_entry_from_partial_state(state_provider, context)
            .await?
            .expect("Storage entry should exist");
        assert_eq!(storage_entry_added.0, fixture.storage_data);
        Ok(())
    }

    #[tokio::test]
    async fn test_write_successful_entry_removed() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = WriteTestFixture {
            storage_data_size: 0,
            storage_data: Vec::new(),
            ..Default::default()
        };
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_readable_range_for_key.clone())?
            .with_mem_readable_range(fixture.mem_readable_range_for_data.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        let res = GeneralHostFunction::<MockStateManager>::host_write(
            &vm,
            state_provider.clone(),
            &mut context,
        )
        .await?;
        // Check host-call result
        assert_eq!(res, fixture.host_call_result_successful());

        // Check partial state after host-call
        let storage_entry_added = fixture
            .get_storage_entry_from_partial_state(state_provider, context)
            .await?;
        assert!(storage_entry_added.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn test_write_by_effective_supervisor() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = WriteTestFixture::with_supervisor_of_written_service(1);
        let outcome = fixture
            .write_with_state_provider(fixture.prepare_state_provider())
            .await?;
        assert_eq!(outcome.result, fixture.host_call_result_successful());
        assert_eq!(
            outcome.storage_entry,
            Some(Octets::from_vec(fixture.storage_data.clone()))
        );
        assert_eq!(
            outcome.modified_service_ids,
            BTreeSet::from([fixture.written_service])
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_write_by_other_service_returns_huh() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        // The balance does not cover the write either, but `HUH` precedes `FULL`
        let fixture = WriteTestFixture {
            written_service_balance: 0,
            ..WriteTestFixture::with_supervisor_of_written_service(2)
        };
        let outcome = fixture
            .write_with_state_provider(fixture.prepare_state_provider())
            .await?;
        assert_eq!(
            outcome.result,
            fixture.host_call_result_with_code(HostCallReturnCode::HUH)
        );
        assert_eq!(
            outcome.storage_entry,
            fixture.prev_storage_data.map(Octets::from_vec)
        );
        assert!(outcome.modified_service_ids.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn test_write_service_not_found_returns_who() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        // No service has the id 3, and `2^32 + 2` names no service even though service 2 exists
        for service_id_reg in [3, (1 << 32) + 2] {
            let fixture = WriteTestFixture {
                service_id_reg,
                ..WriteTestFixture::with_supervisor_of_written_service(1)
            };
            let outcome = fixture
                .write_with_state_provider(fixture.prepare_state_provider())
                .await?;
            assert_eq!(
                outcome.result,
                fixture.host_call_result_with_code(HostCallReturnCode::WHO)
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_write_service_not_found_mem_not_readable_panics() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = WriteTestFixture {
            service_id_reg: 3,
            ..WriteTestFixture::with_supervisor_of_written_service(1)
        };
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_readable_range_for_key.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        let res =
            GeneralHostFunction::<MockStateManager>::host_write(&vm, state_provider, &mut context)
                .await?;
        assert_eq!(res, fixture.host_call_result_panic());
        Ok(())
    }

    #[tokio::test]
    async fn test_write_removing_missing_entry() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture_with_balance = |balance| WriteTestFixture {
            written_service_balance: balance,
            storage_data_size: 0,
            storage_data: Vec::new(),
            prev_storage_data: None,
            prev_storage_data_size: 0,
            ..Default::default()
        };

        // The threshold balance of an account without items is `B_S`, and applies without a footprint change, too
        let fixture = fixture_with_balance(MIN_BASIC_BALANCE - 1);
        let outcome = fixture
            .write_with_state_provider(fixture.prepare_state_provider())
            .await?;
        assert_eq!(outcome.result, fixture.host_call_result_full());
        assert!(outcome.modified_service_ids.is_empty());

        // A removal that changes nothing still modifies the service
        let fixture = fixture_with_balance(MIN_BASIC_BALANCE);
        let outcome = fixture
            .write_with_state_provider(fixture.prepare_state_provider())
            .await?;
        assert_eq!(
            outcome.result,
            fixture.host_call_result_successful_no_prev_entry()
        );
        assert_eq!(
            outcome.modified_service_ids,
            BTreeSet::from([fixture.written_service])
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_write_empty_value_at_offset_beyond_memory() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = WriteTestFixture {
            storage_data_size: 0,
            storage_data: Vec::new(),
            ..Default::default()
        };
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_readable_range_for_key.clone())?
            .with_reg(10, RegValue::MAX)
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        let res =
            GeneralHostFunction::<MockStateManager>::host_write(&vm, state_provider, &mut context)
                .await?;
        assert_eq!(res, fixture.host_call_result_successful());
        Ok(())
    }

    #[tokio::test]
    async fn test_write_mem_not_readable_storage_key() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = WriteTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_readable_range_for_data.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        let res = GeneralHostFunction::<MockStateManager>::host_write(
            &vm,
            state_provider.clone(),
            &mut context,
        )
        .await?;
        // Check host-call result
        assert_eq!(res, fixture.host_call_result_panic());

        // Check partial state after host-call
        let storage_entry_added = fixture
            .get_storage_entry_from_partial_state(state_provider, context)
            .await?
            .expect("Storage entry should exist");
        assert_eq!(storage_entry_added.0, fixture.prev_storage_data.unwrap());
        Ok(())
    }

    #[tokio::test]
    async fn test_write_mem_not_readable_storage_data() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = WriteTestFixture::default();
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_readable_range_for_key.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        let res = GeneralHostFunction::<MockStateManager>::host_write(
            &vm,
            state_provider.clone(),
            &mut context,
        )
        .await?;
        // Check host-call result
        assert_eq!(res, fixture.host_call_result_panic());

        // Check partial state after host-call
        let storage_entry_added = fixture
            .get_storage_entry_from_partial_state(state_provider, context)
            .await?
            .expect("Storage entry should exist");
        assert_eq!(storage_entry_added.0, fixture.prev_storage_data.unwrap());
        Ok(())
    }

    #[tokio::test]
    async fn test_write_insufficient_balance() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = WriteTestFixture {
            written_service_balance: 0,
            ..Default::default()
        };
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_readable_range_for_key.clone())?
            .with_mem_readable_range(fixture.mem_readable_range_for_data.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        let res = GeneralHostFunction::<MockStateManager>::host_write(
            &vm,
            state_provider.clone(),
            &mut context,
        )
        .await?;
        // Check host-call result
        assert_eq!(res, fixture.host_call_result_full());

        // Check partial state after host-call
        let storage_entry_added = fixture
            .get_storage_entry_from_partial_state(state_provider, context)
            .await?
            .expect("Storage entry should exist");
        assert_eq!(storage_entry_added.0, fixture.prev_storage_data.unwrap());
        Ok(())
    }

    #[tokio::test]
    async fn test_write_threshold_balance_backed_by_supervisor_balance(
    ) -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = WriteTestFixture {
            written_service_balance: Balance::MAX,
            prev_storage_data: None,
            prev_storage_data_size: 0,
            ..Default::default()
        };
        // The new entry takes the octets footprint to `2^64 − 1` and the items footprint to 1, and so the threshold balance past `2^64 − 1` by `B_S + B_I`
        let new_entry_octets_footprint =
            34 + (fixture.storage_key_size + fixture.storage_data_size) as u64;
        let required_supervisor_balance = MIN_BASIC_BALANCE + MIN_BALANCE_PER_ITEM;
        for (supervisor_balance, expected_result, is_written) in [
            (
                required_supervisor_balance,
                fixture.host_call_result_successful_no_prev_entry(),
                true,
            ),
            (
                required_supervisor_balance - 1,
                fixture.host_call_result_full(),
                false,
            ),
        ] {
            let outcome = fixture
                .write_with_state_provider(
                    fixture
                        .prepare_state_provider()
                        .with_supervisor_balance(fixture.written_service, supervisor_balance)
                        .with_footprints(
                            fixture.written_service,
                            0,
                            u64::MAX - new_entry_octets_footprint,
                        ),
                )
                .await?;
            assert_eq!(outcome.result, expected_result);
            assert_eq!(outcome.storage_entry.is_some(), is_written);
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_write_items_footprint_at_max_successful() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = WriteTestFixture {
            prev_storage_data: None,
            prev_storage_data_size: 0,
            ..Default::default()
        };
        // One more item takes the items footprint to `2^32 − 1`
        let (res, storage_entry) = fixture.write_with_footprints(u32::MAX - 1, 0).await?;
        assert_eq!(res, fixture.host_call_result_successful_no_prev_entry());
        assert!(storage_entry.is_some());
        Ok(())
    }

    #[tokio::test]
    async fn test_write_items_footprint_out_of_range_returns_full() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = WriteTestFixture {
            prev_storage_data: None,
            prev_storage_data_size: 0,
            ..Default::default()
        };
        // One more item takes the items footprint to `2^32`
        let (res, storage_entry) = fixture.write_with_footprints(u32::MAX, 0).await?;
        assert_eq!(res, fixture.host_call_result_full());
        assert!(storage_entry.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn test_write_octets_footprint_out_of_range_returns_full() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let fixture = WriteTestFixture {
            prev_storage_data: None,
            prev_storage_data_size: 0,
            ..Default::default()
        };
        // The new entry's octets take the octets footprint to `2^64` or more
        let (res, storage_entry) = fixture.write_with_footprints(0, u64::MAX - 100).await?;
        assert_eq!(res, fixture.host_call_result_full());
        assert!(storage_entry.is_none());
        Ok(())
    }
}

mod info_tests {
    use super::*;

    struct InfoTestFixture {
        accumulate_host: ServiceId,
        accumulate_host_metadata: AccountMetadata,
        info_service_id: ServiceId,
        info_service_metadata: AccountMetadata,
        mem_write_offset: MemAddress,
        mem_writable_range: Range<MemAddress>,
        info_offset: usize,
        info_length: usize,
    }

    impl Default for InfoTestFixture {
        fn default() -> Self {
            let mem_write_offset = PAGE_SIZE as MemAddress;
            let info_length = 15;
            let mem_writable_range = mem_write_offset..mem_write_offset + info_length as MemAddress;
            Self {
                accumulate_host: 1,
                info_service_id: 2,
                accumulate_host_metadata: AccountMetadata {
                    code_hash: CodeHash::from_slice(vec![0xBB; 32].as_slice()).unwrap(),
                    balance: 500_000,
                    gas_limit_accumulate: 200,
                    gas_limit_on_transfer: 50,
                    created_at: 0,
                    last_accumulate_at: 100,
                    parent_service_id: 0,
                    ..Default::default()
                },
                info_service_metadata: AccountMetadata {
                    code_hash: CodeHash::from_slice(vec![0xAA; 32].as_slice()).unwrap(),
                    balance: 100_000,
                    gas_limit_accumulate: 150,
                    gas_limit_on_transfer: 50,
                    created_at: 10,
                    last_accumulate_at: 20,
                    parent_service_id: 1,
                    ..Default::default()
                },
                mem_write_offset,
                info_offset: 5,
                info_length,
                mem_writable_range,
            }
        }
    }

    impl InfoTestFixture {
        fn prepare_vm_builder(&self) -> Result<VMStateBuilder, Box<dyn Error>> {
            VMStateBuilder::builder()
                .with_pc(0)
                .with_gas_counter(100_000)
                .with_reg(7, self.info_service_id)
                .with_reg(8, self.mem_write_offset)
                .with_reg(9, self.info_offset as RegValue)
                .with_reg(10, self.info_length as RegValue)
                .with_empty_mem()
                .with_mem_writable_range(self.mem_writable_range.clone())
        }

        fn prepare_state_provider(&self) -> MockStateManager {
            MockStateManager::builder()
                .with_account(self.info_service_id, self.info_service_metadata.clone())
                .with_account(self.accumulate_host, self.accumulate_host_metadata.clone())
        }

        fn prepare_state_provider_no_account(&self) -> MockStateManager {
            MockStateManager::builder()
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

        fn host_call_result_successful(&self) -> HostCallResult {
            let account_info = self
                .info_service_metadata
                .encode_for_info_hostcall()
                .unwrap();
            HostCallResult {
                exit_reason: ExitReason::Continue,
                vm_change: HostCallVMStateChange {
                    gas_charge: INFO_GAS,
                    r7_write: Some(account_info.len() as RegValue),
                    r8_write: None,
                    memory_write: Some(MemWrite::new(
                        self.mem_write_offset,
                        account_info[self.info_offset..self.info_offset + self.info_length]
                            .to_vec(),
                    )),
                    writable_pages: None,
                },
            }
        }

        fn host_call_result_successful_accumulate_host(&self) -> HostCallResult {
            let account_info = self
                .accumulate_host_metadata
                .encode_for_info_hostcall()
                .unwrap();
            HostCallResult {
                exit_reason: ExitReason::Continue,
                vm_change: HostCallVMStateChange {
                    gas_charge: INFO_GAS,
                    r7_write: Some(account_info.len() as RegValue),
                    r8_write: None,
                    memory_write: Some(MemWrite::new(
                        self.mem_write_offset,
                        account_info[self.info_offset..self.info_offset + self.info_length]
                            .to_vec(),
                    )),
                    writable_pages: None,
                },
            }
        }

        fn host_call_result_panic() -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Panic,
                vm_change: HostCallVMStateChange {
                    gas_charge: INFO_GAS,
                    r7_write: None,
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }

        fn host_call_result_none() -> HostCallResult {
            HostCallResult {
                exit_reason: ExitReason::Continue,
                vm_change: HostCallVMStateChange {
                    gas_charge: INFO_GAS,
                    r7_write: Some(HostCallReturnCode::NONE as RegValue),
                    r8_write: None,
                    memory_write: None,
                    writable_pages: None,
                },
            }
        }
    }

    #[tokio::test]
    async fn test_info_successful() -> Result<(), Box<dyn Error>> {
        let fixture = InfoTestFixture::default();
        let vm = fixture.prepare_vm_builder()?.build();
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = GeneralHostFunction::<MockStateManager>::host_info(
            fixture.accumulate_host,
            &vm,
            state_provider,
            &mut context,
        )
        .await?;
        assert_eq!(res, fixture.host_call_result_successful());
        Ok(())
    }

    #[tokio::test]
    async fn test_info_service_id_out_of_range_returns_none() -> Result<(), Box<dyn Error>> {
        let fixture = InfoTestFixture::default();
        let out_of_range_service_id = (1u64 << 32) + fixture.info_service_id as u64;
        let vm = fixture
            .prepare_vm_builder()?
            .with_reg(7, out_of_range_service_id)
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        let res = GeneralHostFunction::<MockStateManager>::host_info(
            fixture.accumulate_host,
            &vm,
            state_provider,
            &mut context,
        )
        .await?;
        assert_eq!(res, InfoTestFixture::host_call_result_none());
        Ok(())
    }

    #[tokio::test]
    async fn test_info_successful_accumulate_host() -> Result<(), Box<dyn Error>> {
        let fixture = InfoTestFixture::default();
        let vm = fixture.prepare_vm_builder()?.with_reg(7, u64::MAX).build();
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = GeneralHostFunction::<MockStateManager>::host_info(
            fixture.accumulate_host,
            &vm,
            state_provider,
            &mut context,
        )
        .await?;
        assert_eq!(res, fixture.host_call_result_successful_accumulate_host());
        Ok(())
    }

    #[tokio::test]
    async fn test_info_mem_not_writable() -> Result<(), Box<dyn Error>> {
        let fixture = InfoTestFixture::default();
        // Overwrite mem access as `ReadOnly`
        let vm = fixture
            .prepare_vm_builder()?
            .with_mem_readable_range(fixture.mem_writable_range.clone())?
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = GeneralHostFunction::<MockStateManager>::host_info(
            fixture.accumulate_host,
            &vm,
            state_provider,
            &mut context,
        )
        .await?;
        assert_eq!(res, InfoTestFixture::host_call_result_panic());
        Ok(())
    }

    #[tokio::test]
    async fn test_info_empty_range_at_offset_beyond_memory() -> Result<(), Box<dyn Error>> {
        let fixture = InfoTestFixture {
            info_length: 0,
            ..Default::default()
        };
        let vm = fixture
            .prepare_vm_builder()?
            .with_reg(8, OFFSET_BEYOND_MEMORY)
            .build();
        let state_provider = Arc::new(fixture.prepare_state_provider());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        let res = GeneralHostFunction::<MockStateManager>::host_info(
            fixture.accumulate_host,
            &vm,
            state_provider,
            &mut context,
        )
        .await?;
        assert_eq!(res.exit_reason, ExitReason::Continue);
        assert_eq!(
            res.vm_change.r7_write,
            fixture.host_call_result_successful().vm_change.r7_write
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_info_account_not_found() -> Result<(), Box<dyn Error>> {
        let fixture = InfoTestFixture::default();
        let vm = fixture.prepare_vm_builder()?.build();
        let state_provider = Arc::new(fixture.prepare_state_provider_no_account());
        let mut context = fixture
            .prepare_invocation_context(state_provider.clone())
            .await?;

        // Check host-call result
        let res = GeneralHostFunction::<MockStateManager>::host_info(
            fixture.accumulate_host,
            &vm,
            state_provider,
            &mut context,
        )
        .await?;
        assert_eq!(res, InfoTestFixture::host_call_result_none());
        Ok(())
    }
}

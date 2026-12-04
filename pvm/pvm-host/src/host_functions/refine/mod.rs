#[cfg(test)]
mod tests;

use crate::{
    context::InvocationContext,
    error::HostCallError,
    host_functions::{
        host_function_gas_costs::*, HostCallResult, HostCallReturnCode, InnerPVMResultConstant::*,
    },
    inner_vm::{InnerPVM, ProgramModule},
    macros::*,
    utils::zero_pad_single_block,
};
use fr_codec::prelude::*;
use fr_common::{
    Hash32, ServiceId, TimeslotIndex, UnsignedGas, MAX_EXPORTS_PER_PACKAGE, SEGMENT_SIZE,
};
use fr_pvm_core::{
    interpreter::Interpreter,
    state::{
        memory::AccessType,
        state_change::HostCallVMStateChange,
        vm_state::{RegIndex, Registers, VMState},
    },
};
use fr_pvm_types::{
    common::{ExportDataSegment, MemAddress, RegValue},
    constants::{MAX_INNER_PVM_INSTANCES, MAX_MODULE_HANDLES_IN_USE, PAGE_SIZE},
    exit_reason::ExitReason,
};
use fr_state::{provider::HostStateProvider, types::Timeslot};
use std::{marker::PhantomData, sync::Arc};

pub struct RefineHostFunction<S> {
    _phantom: PhantomData<S>,
}
impl<S: HostStateProvider> RefineHostFunction<S> {
    /// Performs a historical preimage lookup for the specified account and hash,
    /// retrieving the preimage data if available.
    ///
    /// This is the only stateful operation in the refinement process and allows auditors to access
    /// states required for execution of the refinement through historical lookups.
    pub async fn host_historical_lookup(
        refine_service_id: ServiceId,
        vm: &VMState,
        context: &mut InvocationContext<S>,
        state_provider: Arc<S>,
    ) -> Result<HostCallResult, HostCallError> {
        tracing::debug!("Hostcall invoked: HISTORICAL_LOOKUP");
        let gas = HISTORICAL_LOOKUP_BASE_GAS.saturating_add(memory_sized_gas(
            HISTORICAL_LOOKUP_GAS_PER_1024_OCTETS,
            vm.read_reg(11),
        ));
        check_out_of_gas!(vm.gas_counter, gas);
        let x = get_refine_x!(context);

        // --- Read from Memory (Err: Panic)

        let Some(lookup_hash) = read_hash(vm, 8) else {
            host_call_panic!(gas)
        };

        // --- Historical Lookup (Err: NONE)

        let Some(preimage) = Self::lookup_historical_preimage(
            refine_service_id,
            vm,
            7,
            &lookup_hash,
            x.invoke_args.package.context.lookup_anchor_timeslot,
            state_provider,
        )
        .await?
        else {
            continue_none!(gas)
        };

        // --- Check Memory Write Access (Err: Panic)

        let preimage_offset = vm
            .read_reg_as_usize(10)
            .unwrap_or(preimage.len())
            .min(preimage.len());
        let min_preimage_len = preimage.len().saturating_sub(preimage_offset);
        let lookup_size = vm
            .read_reg_as_usize(11)
            .unwrap_or(min_preimage_len)
            .min(min_preimage_len);

        let Ok(buf_offset) = vm.read_reg_as_mem_address(9) else {
            host_call_panic!(gas)
        };
        if !vm.memory.is_address_range_writable(buf_offset, lookup_size) {
            host_call_panic!(gas)
        }

        // --- OK

        tracing::debug!("HISTORICAL_LOOKUP key={lookup_hash} len={lookup_size}");
        continue_with_vm_change!(
            gas: gas,
            r7: preimage.len(),
            mem_offset: buf_offset,
            mem_data: preimage[preimage_offset..preimage_offset + lookup_size].to_vec()
        )
    }

    /// Appends an entry to the export segments vector using the value loaded from memory.
    /// This export segments vector will be written to the ImportDA after the successful execution
    /// of the refinement process.
    pub fn host_export(
        vm: &VMState,
        context: &mut InvocationContext<S>,
    ) -> Result<HostCallResult, HostCallError> {
        tracing::debug!("Hostcall invoked: EXPORT");
        let gas = EXPORT_GAS;
        check_out_of_gas!(vm.gas_counter, gas);
        let x = get_mut_refine_x!(context);

        // --- Read from Memory (Err: Panic)

        let Ok(offset) = vm.read_reg_as_mem_address(7) else {
            host_call_panic!(gas)
        };
        let export_size = vm
            .read_reg_as_usize(8)
            .unwrap_or(SEGMENT_SIZE)
            .min(SEGMENT_SIZE);

        if !vm.memory.is_address_range_readable(offset, export_size) {
            host_call_panic!(gas)
        }
        let Ok(data_segment_octets) = vm.memory.read_bytes(offset, export_size) else {
            host_call_panic!(gas)
        };

        // --- Check Exports Count (Err: FULL)

        let next_export_segments_offset =
            x.export_segments.len() + x.invoke_args.export_segments_offset;
        if next_export_segments_offset >= MAX_EXPORTS_PER_PACKAGE {
            continue_full!(gas)
        }

        // --- OK

        let data_segment: ExportDataSegment =
            zero_pad_single_block::<SEGMENT_SIZE>(data_segment_octets)
                .ok_or(HostCallError::DataSegmentTooLarge)?; // unreachable; export size bounded to `SEGMENT_SIZE`

        x.export_segments.push(data_segment);

        tracing::debug!("EXPORT next_exports_offset={next_export_segments_offset}");
        continue_with_vm_change!(gas: gas,r7: next_export_segments_offset)
    }

    /// Compiles a program into a module, which `machine` instantiates as inner VMs.
    ///
    /// The mode `m` in `r7` reads the program from memory (0) or from a historical preimage (1).
    /// The refine context uses at most `MAX_MODULE_HANDLES_IN_USE` module handles.
    /// The new module takes the smallest handle that is not in use.
    /// The handle of an expunged module stays in use until the inner VMs instantiated from it are expunged too.
    pub async fn host_compile(
        refine_service_id: ServiceId,
        vm: &VMState,
        context: &mut InvocationContext<S>,
        state_provider: Arc<S>,
    ) -> Result<HostCallResult, HostCallError> {
        tracing::debug!("Hostcall invoked: COMPILE");
        let mode = vm.read_reg(7);
        let gas = compile_gas(mode, vm.read_reg(9));
        check_out_of_gas!(vm.gas_counter, gas);
        let x = get_mut_refine_x!(context);

        // --- Check Module Handle Count (Err: FULL)

        if x.module_handles_in_use().len() >= MAX_MODULE_HANDLES_IN_USE {
            continue_full!(gas)
        }

        // --- Read Program from Memory (Err: Panic) or Historical Preimage (Err: Panic, NONE)

        let program = match mode {
            0 => {
                let Some(program) = read_memory_range(vm, vm.read_reg(8), vm.read_reg(9)) else {
                    host_call_panic!(gas)
                };
                program
            }
            1 => {
                let Some(preimage_hash) = read_hash(vm, 8) else {
                    host_call_panic!(gas)
                };
                let Some(preimage) = Self::lookup_historical_preimage(
                    refine_service_id,
                    vm,
                    11,
                    &preimage_hash,
                    x.invoke_args.package.context.lookup_anchor_timeslot,
                    state_provider,
                )
                .await?
                else {
                    continue_none!(gas)
                };
                let program_offset = vm
                    .read_reg_as_usize(10)
                    .unwrap_or(preimage.len())
                    .min(preimage.len());
                let max_program_size = preimage.len() - program_offset;
                let program_size = vm
                    .read_reg_as_usize(9)
                    .unwrap_or(max_program_size)
                    .min(max_program_size);
                preimage[program_offset..program_offset + program_size].to_vec()
            }
            _ => continue_huh!(gas),
        };

        // --- Check Program Format (Err: HUH)

        // `deblob(p, 0)` validates the program blob
        let Ok(module) = ProgramModule::compile(&program) else {
            continue_huh!(gas)
        };

        // --- OK

        let module_handle = x.add_program_module(module); // k

        tracing::debug!("COMPILE module_handle={module_handle}");
        continue_with_vm_change!(gas: gas, r7: module_handle)
    }

    /// Initializes an inner VM with the program of a module and the initial program counter.
    ///
    /// Memory of the inner VM is initialized with zero value cells and `Inaccessible` pages.
    /// The refine context holds at most `MAX_INNER_PVM_INSTANCES` inner VMs.
    /// The new inner VM takes the smallest id that no inner VM holds, so an id freed by `expunge` is reused.
    pub fn host_machine(
        vm: &VMState,
        context: &mut InvocationContext<S>,
    ) -> Result<HostCallResult, HostCallError> {
        tracing::debug!("Hostcall invoked: MACHINE");
        let gas = MACHINE_GAS;
        check_out_of_gas!(vm.gas_counter, gas);
        let x = get_mut_refine_x!(context);

        // --- Check Inner VM Count (Err: FULL)

        if x.pvm_instances.len() >= MAX_INNER_PVM_INSTANCES {
            continue_full!(gas)
        }

        // --- Check Module Handle (Err: WHO)

        let Ok(module_handle) = vm.read_reg_as_usize(7) else {
            continue_who!(gas)
        };
        let Some(module) = x.program_modules.get(&module_handle) else {
            continue_who!(gas)
        };

        // --- Check Initial PC (Err: HUH)

        // `compile` validated the program blob, so only the initial pc `i` can fail `deblob(c[h], i)`
        let initial_pc = vm.read_reg(8);
        let Ok(inner_vm) = InnerPVM::instantiate(module, module_handle, initial_pc) else {
            continue_huh!(gas)
        };

        // --- OK

        let inner_vm_id = x.add_pvm_instance(inner_vm); // n

        tracing::debug!("MACHINE instance_id={inner_vm_id} module_handle={module_handle}");
        continue_with_vm_change!(gas: gas,r7: inner_vm_id)
    }

    /// Peeks data from the inner VM memory and copies it to the external host VM memory.
    ///
    /// `HostVM` `<--(peek)--` `InnerVM`
    pub fn host_peek(
        vm: &VMState,
        context: &mut InvocationContext<S>,
    ) -> Result<HostCallResult, HostCallError> {
        tracing::debug!("Hostcall invoked: PEEK");
        let gas = PEEK_BASE_GAS
            .saturating_add(memory_sized_gas(PEEK_GAS_PER_1024_OCTETS, vm.read_reg(10)));
        check_out_of_gas!(vm.gas_counter, gas);
        let x = get_refine_x!(context);

        // --- Check HostVM Memory Write Access (Err: Panic)

        let Ok(memory_offset) = vm.read_reg_as_mem_address(8) else {
            host_call_panic!(gas)
        };
        let Ok(data_size) = vm.read_reg_as_usize(10) else {
            host_call_panic!(gas)
        };

        if !vm
            .memory
            .is_address_range_writable(memory_offset, data_size)
        {
            host_call_panic!(gas)
        }

        // --- Check InnerVM Id (Err: WHO)

        let Ok(inner_vm_id) = vm.read_reg_as_usize(7) else {
            continue_who!(gas)
        };
        let Some(inner_memory) = x.get_inner_vm_memory(inner_vm_id) else {
            continue_who!(gas)
        };

        // --- Check InnerVM Memory Read Access (Err: OOB)

        let Ok(inner_memory_offset) = vm.read_reg_as_mem_address(9) else {
            continue_oob!(gas)
        };
        if !inner_memory.is_address_range_readable(inner_memory_offset, data_size) {
            continue_oob!(gas)
        }
        let Ok(data) = inner_memory.read_bytes(inner_memory_offset, data_size) else {
            continue_oob!(gas)
        };

        // --- OK

        continue_with_vm_change!(gas: gas,r7: HostCallReturnCode::OK, mem_offset: memory_offset, mem_data: data)
    }

    /// Pokes data into the inner VM memory from the external host VM memory.
    ///
    /// `HostVM` `--(poke)-->` `InnerVM`
    pub fn host_poke(
        vm: &VMState,
        context: &mut InvocationContext<S>,
    ) -> Result<HostCallResult, HostCallError> {
        tracing::debug!("Hostcall invoked: POKE");
        let gas = POKE_BASE_GAS
            .saturating_add(memory_sized_gas(POKE_GAS_PER_1024_OCTETS, vm.read_reg(10)));
        check_out_of_gas!(vm.gas_counter, gas);
        let x = get_mut_refine_x!(context);

        // --- Check HostVM Memory Read Access (Err: Panic)

        let Ok(memory_offset) = vm.read_reg_as_mem_address(8) else {
            host_call_panic!(gas)
        };
        let Ok(data_size) = vm.read_reg_as_usize(10) else {
            host_call_panic!(gas)
        };
        if !vm
            .memory
            .is_address_range_readable(memory_offset, data_size)
        {
            host_call_panic!(gas)
        }
        let Ok(data) = vm.memory.read_bytes(memory_offset, data_size) else {
            host_call_panic!(gas)
        };

        // --- Check InnerVM Id (Err: WHO)

        let Ok(inner_vm_id) = vm.read_reg_as_usize(7) else {
            continue_who!(gas)
        };
        let Some(inner_memory_mut) = x.get_mut_inner_vm_memory(inner_vm_id) else {
            continue_who!(gas)
        };

        // --- Check InnerVM Memory Write Access (Err: OOB)

        let Ok(inner_memory_offset) = vm.read_reg_as_mem_address(9) else {
            continue_oob!(gas)
        };
        if !inner_memory_mut.is_address_range_writable(inner_memory_offset, data_size) {
            continue_oob!(gas)
        }

        // --- OK (with OOB check)

        let Ok(_) = inner_memory_mut.write_bytes(inner_memory_offset as MemAddress, &data) else {
            continue_oob!(gas)
        };
        continue_ok!(gas)
    }

    /// Allocates or deallocates a range of inner VM memory pages.
    /// This is done by updating accessibility of the pages. Optionally, values can be cleared.
    pub fn host_pages(
        vm: &VMState,
        context: &mut InvocationContext<S>,
    ) -> Result<HostCallResult, HostCallError> {
        tracing::debug!("Hostcall invoked: PAGES");
        let gas = pages_gas(vm.read_reg(10), vm.read_reg(9));
        check_out_of_gas!(vm.gas_counter, gas);
        let x = get_mut_refine_x!(context);

        // --- Check InnerVM Id (Err: WHO)

        let Ok(inner_vm_id) = vm.read_reg_as_usize(7) else {
            continue_who!(gas)
        };
        let Some(inner_memory_mut) = x.get_mut_inner_vm_memory(inner_vm_id) else {
            continue_who!(gas)
        };

        // --- Check InnerVM Memory State (Err: HUH)

        let Ok(inner_memory_page_offset) = vm.read_reg_as_usize(8) else {
            continue_huh!(gas)
        };
        let Ok(pages_count) = vm.read_reg_as_usize(9) else {
            continue_huh!(gas)
        };
        let Ok(mode) = vm.read_reg_as_usize(10) else {
            continue_huh!(gas)
        };

        if mode > 4
            || inner_memory_page_offset < 16
            || inner_memory_page_offset + pages_count >= (1 << 32) / PAGE_SIZE
        {
            continue_huh!(gas)
        }

        // cannot allocate new pages without clearing values
        let page_start = inner_memory_page_offset;
        let page_end = inner_memory_page_offset + pages_count;
        if mode > 2 && !inner_memory_mut.is_page_range_readable(page_start..page_end) {
            continue_huh!(gas)
        }

        // --- OK (with HUH checks)

        // conditionally clear values
        if mode < 3 {
            let address_offset = (inner_memory_page_offset * PAGE_SIZE) as MemAddress;
            let data_size = pages_count * PAGE_SIZE;
            let Ok(_) = inner_memory_mut.write_bytes(address_offset, &vec![0u8; data_size]) else {
                continue_huh!(gas)
            };
        }

        // set access types
        let access_type = match mode {
            0 => AccessType::Inaccessible,
            1 | 3 => AccessType::ReadOnly,
            2 | 4 => AccessType::ReadWrite,
            _ => continue_huh!(gas),
        };
        let Ok(_) = inner_memory_mut.set_page_range_access(page_start..page_end, access_type)
        else {
            continue_huh!(gas)
        };

        tracing::debug!("PAGES instance_id={inner_vm_id} mode={mode} pages={page_start}..{page_end} access={access_type:?}");
        continue_ok!(gas)
    }

    /// Invokes the inner VM with its program using the PVM general invocation function `Ψ`.
    ///
    /// The gas limit and initial register values for the inner VM are read from the memory of the host VM.
    /// Upon completion, the posterior state (e.g., gas counter, memory, registers) of the inner VM is
    /// written back to the memory of the host VM, while the final state of the inner VM's memory
    /// is preserved within the inner VM.
    /// The host VM pays the gas limit of the inner VM on top of `M_K` and gets back the gas the inner VM leaves.
    pub fn host_invoke(
        vm: &VMState,
        context: &mut InvocationContext<S>,
    ) -> Result<HostCallResult, HostCallError> {
        tracing::debug!("Hostcall invoked: INVOKE");

        // --- Read Gas Limit of InnerVM (`g_R`, 0 when the HostVM memory is not writable)

        let memory_offset = vm
            .read_reg_as_mem_address(8)
            .ok()
            .filter(|&memory_offset| vm.memory.is_address_range_writable(memory_offset, 112));
        let gas_limit =
            match memory_offset.map(|memory_offset| vm.memory.read_bytes(memory_offset, 8)) {
                Some(Ok(gas_limit_octets)) => {
                    UnsignedGas::decode_fixed(&mut gas_limit_octets.as_slice(), 8)?
                }
                _ => 0,
            };
        let gas = INVOKE_BASE_GAS.saturating_add(gas_limit);
        check_out_of_gas!(vm.gas_counter, gas);
        let x = get_mut_refine_x!(context);

        // --- Check HostVM Memory Write Access and Read Registers (Err: Panic)

        let Some(memory_offset) = memory_offset else {
            host_call_panic!(gas)
        };
        let mut regs = Registers::default();
        for (i, reg) in regs.iter_mut().enumerate() {
            let Ok(read_val) = vm
                .memory
                .read_bytes(memory_offset + 8 + 8 * i as MemAddress, 8)
            else {
                host_call_panic!(gas)
            };
            *reg = RegValue::decode_fixed(&mut read_val.as_slice(), 8)?;
        }

        // --- Check InnerVM Id (Err: WHO)

        let Ok(inner_vm_id) = vm.read_reg_as_usize(7) else {
            continue_who!(gas)
        };
        let Some(inner_vm_mut) = x.pvm_instances.get_mut(&inner_vm_id) else {
            continue_who!(gas)
        };

        // --- PVM Invocation

        // Construct a new `VMState` for the general invocation function.
        let mut inner_vm_state_copy = VMState {
            regs,
            memory: inner_vm_mut.memory.clone(),
            pc: inner_vm_mut.pc,
            gas_counter: gas_limit
                .try_into()
                .map_err(|_| HostCallError::GasLimitOverflow(gas_limit))?,
            is_basic_block_gas_charged: inner_vm_mut.is_basic_block_gas_charged,
        };

        // Invoke the PVM on the program of the module that `machine` instantiated
        let inner_vm_program_state = inner_vm_mut.program_state.clone();
        let inner_vm_exit_reason =
            Interpreter::invoke_general(&mut inner_vm_state_copy, &inner_vm_program_state)?
                .exit_reason;

        // Apply the mutation of the `VMState` to the InnerVM state of the refine context
        inner_vm_mut.pc = inner_vm_state_copy.pc;
        inner_vm_mut.memory = inner_vm_state_copy.memory;
        inner_vm_mut.is_basic_block_gas_charged = inner_vm_state_copy.is_basic_block_gas_charged;

        // 112-byte mem write
        let inner_vm_remaining_gas = inner_vm_state_copy.gas_counter.max(0) as UnsignedGas; // g_R'
        let mut host_buf = vec![];
        inner_vm_remaining_gas.encode_to_fixed(&mut host_buf, 8)?;
        for reg in inner_vm_state_copy.regs {
            reg.encode_to_fixed(&mut host_buf, 8)?;
        }
        // `ϱ' = ϱ - g + g_R'`
        let gas_charge = gas - inner_vm_remaining_gas;

        // --- OK (Handle PVM Exit Reasons: HOST, FAULT, OOG, PANIC, HALT)

        tracing::debug!("INVOKE instance_id={inner_vm_id} exit_reason={inner_vm_exit_reason:?}");
        match inner_vm_exit_reason {
            ExitReason::HostCall(host_call_id) => {
                inner_vm_mut.pc = Interpreter::next_pc(inner_vm_mut.pc, &inner_vm_program_state);
                continue_with_vm_change!(
                    gas: gas_charge,
                    r7: HOST,
                    r8: host_call_id,
                    mem_offset: memory_offset,
                    mem_data: host_buf
                )
            }
            ExitReason::PageFault(address) => {
                continue_with_vm_change!(
                    gas: gas_charge,
                    r7: FAULT,
                    r8: address,
                    mem_offset: memory_offset,
                    mem_data: host_buf
                )
            }
            ExitReason::OutOfGas => {
                continue_with_vm_change!(
                    gas: gas_charge,
                    r7: OOG,
                    mem_offset: memory_offset,
                    mem_data: host_buf
                )
            }
            ExitReason::Panic => {
                continue_with_vm_change!(
                    gas: gas_charge,
                    r7: PANIC,
                    mem_offset: memory_offset,
                    mem_data: host_buf
                )
            }
            ExitReason::RegularHalt => {
                continue_with_vm_change!(
                    gas: gas_charge,
                    r7: HALT,
                    mem_offset: memory_offset,
                    mem_data: host_buf
                )
            }

            _ => Err(HostCallError::InvalidExitReason),
        }
    }

    /// Removes an inner VM or a program module from the refine context.
    ///
    /// Mode 0 (`r7`) removes the inner VM of id `r8` and returns its pc. Mode 1 removes the module of handle `r8`.
    /// The inner VMs instantiated from a removed module remain.
    pub fn host_expunge(
        vm: &VMState,
        context: &mut InvocationContext<S>,
    ) -> Result<HostCallResult, HostCallError> {
        tracing::debug!("Hostcall invoked: EXPUNGE");
        let gas = EXPUNGE_GAS;
        check_out_of_gas!(vm.gas_counter, gas);
        let x = get_mut_refine_x!(context);

        match vm.read_reg(7) {
            0 => {
                // --- Check InnerVM Id (Err: WHO)

                let Ok(inner_vm_id) = vm.read_reg_as_usize(8) else {
                    continue_who!(gas)
                };
                let Some(inner_vm) = x.remove_pvm_instance(inner_vm_id) else {
                    continue_who!(gas)
                };

                // --- OK

                tracing::debug!("EXPUNGE instance_id={inner_vm_id}");
                continue_with_vm_change!(gas: gas, r7: inner_vm.pc)
            }
            1 => {
                // --- Check Module Handle (Err: WHO)

                let Ok(module_handle) = vm.read_reg_as_usize(8) else {
                    continue_who!(gas)
                };
                if x.remove_program_module(module_handle).is_none() {
                    continue_who!(gas)
                }

                // --- OK

                tracing::debug!("EXPUNGE module_handle={module_handle}");
                continue_ok!(gas)
            }
            _ => continue_huh!(gas),
        }
    }

    /// Looks up a historical preimage (`Λ`) as of the lookup anchor, in the account that register `service_id_reg_index` names.
    /// `2^64 - 1` names the refining service itself.
    ///
    /// Returns `None` when the account does not exist or the preimage was not available.
    async fn lookup_historical_preimage(
        refine_service_id: ServiceId,
        vm: &VMState,
        service_id_reg_index: RegIndex,
        preimage_hash: &Hash32,
        lookup_anchor_timeslot: TimeslotIndex,
        state_provider: Arc<S>,
    ) -> Result<Option<Vec<u8>>, HostCallError> {
        let service_id = if vm.read_reg(service_id_reg_index) == RegValue::MAX {
            refine_service_id
        } else {
            let Ok(service_id) = vm.read_reg_as_service_id(service_id_reg_index) else {
                return Ok(None);
            };
            service_id
        };
        if !state_provider.account_exists(service_id).await? {
            return Ok(None);
        }
        Ok(state_provider
            .lookup_historical_preimage(
                service_id,
                &Timeslot::new(lookup_anchor_timeslot),
                preimage_hash,
            )
            .await?)
    }
}

/// Reads the hash at the memory offset in register `offset_reg_index`, or returns `None` when it is not readable.
fn read_hash(vm: &VMState, offset_reg_index: RegIndex) -> Option<Hash32> {
    let offset = vm.read_reg_as_mem_address(offset_reg_index).ok()?;
    vm.memory.read_bytes_fixed(offset).ok().map(Hash32::new)
}

/// Reads `size` octets of memory from `offset`, or returns `None` when the range is not readable.
///
/// An empty range is readable at any offset.
fn read_memory_range(vm: &VMState, offset: RegValue, size: RegValue) -> Option<Vec<u8>> {
    if size == 0 {
        return Some(Vec::new());
    }
    let offset = MemAddress::try_from(offset).ok()?;
    let size = usize::try_from(size).ok()?;
    vm.memory.read_bytes(offset, size).ok()
}

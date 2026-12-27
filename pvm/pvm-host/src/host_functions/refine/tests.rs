use crate::{
    context::InvocationContext,
    host_functions::{
        host_function_gas_costs::*,
        refine::RefineHostFunction,
        test_utils::{
            InvocationContextBuilder, MockStateManager, VMStateBuilder, OFFSET_BEYOND_MEMORY,
        },
        HostCallResult, HostCallReturnCode,
    },
    inner_vm::{InnerPVM, ProgramModule},
};
use fr_common::{
    utils::tracing::setup_tracing, ByteArray, Hash32, ServiceId, SignedGas, TimeslotIndex,
    UnsignedGas,
};
use fr_pvm_core::state::{
    state_change::{HostCallVMStateChange, VMStateMutator},
    vm_state::VMState,
};
use fr_pvm_types::{
    common::{MemAddress, RegValue},
    constants::{
        INIT_ZONE_SIZE, MAX_INNER_PVM_INSTANCES, MAX_MODULE_HANDLES_IN_USE, MEMORY_SIZE, PAGE_SIZE,
    },
    exit_reason::ExitReason,
};
use std::{error::Error, sync::Arc};

const REFINE_SERVICE_ID: ServiceId = 1;
const LOOKUP_ANCHOR_TIMESLOT: TimeslotIndex = 100;
const PREIMAGE_HASH: Hash32 = ByteArray([7; 32]);

/// Offset of the only readable page, which holds a program or a preimage hash
const READABLE_PAGE_OFFSET: MemAddress = (INIT_ZONE_SIZE + PAGE_SIZE) as MemAddress;

/// A program with an empty jump table and a single `trap` instruction.
const SINGLE_TRAP: [u8; 5] = [0, 0, 1, 0, 1];

/// A program of a single `unlikely`, which does not end a basic block, so `deblob` fails.
const SINGLE_UNLIKELY: [u8; 5] = [0, 0, 1, 2, 1];

/// A program whose only basic block is `ecalli 0` followed by `trap`.
/// `|j| = 0`, `z = 0`, `|c| = 3`, `c = [ecalli, 0, trap]`, `k = 0b101`
const ECALLI_THEN_TRAP: [u8; 7] = [0, 0, 3, 10, 0, 0, 0b101];

fn program_modules(
    program_code: &[u8],
    module_count: usize,
) -> Result<Vec<ProgramModule>, Box<dyn Error>> {
    let module = ProgramModule::compile(program_code)?;
    Ok(vec![module; module_count])
}

/// Instantiates `program_code` at pc 0, as if it were the module of handle 0.
fn inner_pvm(program_code: &[u8]) -> Result<InnerPVM, Box<dyn Error>> {
    let module = ProgramModule::compile(program_code)?;
    Ok(InnerPVM::instantiate(&module, 0, 0)?)
}

/// Returns the result of a host call that writes `r7` only.
fn continue_result(r7: RegValue, gas_charge: UnsignedGas) -> HostCallResult {
    HostCallResult {
        exit_reason: ExitReason::Continue,
        vm_change: HostCallVMStateChange {
            gas_charge,
            r7_write: Some(r7),
            r8_write: None,
            memory_write: None,
            writable_pages: None,
        },
    }
}

/// Runs `machine` with the module handle `h` and the initial pc `i`.
fn machine(
    context: &mut InvocationContext<MockStateManager>,
    module_handle: RegValue,
    initial_pc: RegValue,
) -> Result<HostCallResult, Box<dyn Error>> {
    machine_from_host_gas(context, module_handle, initial_pc, 100_000)
}

/// Runs `machine` from a host VM with `gas_counter`.
fn machine_from_host_gas(
    context: &mut InvocationContext<MockStateManager>,
    module_handle: RegValue,
    initial_pc: RegValue,
    gas_counter: SignedGas,
) -> Result<HostCallResult, Box<dyn Error>> {
    let vm = VMStateBuilder::builder()
        .with_gas_counter(gas_counter)
        .with_reg(7, module_handle)
        .with_reg(8, initial_pc)
        .build();
    Ok(RefineHostFunction::<MockStateManager>::host_machine(
        &vm, context,
    )?)
}

/// Runs `expunge` with the mode `m` and the inner VM id or module handle `n`.
fn expunge(
    context: &mut InvocationContext<MockStateManager>,
    mode: RegValue,
    id: RegValue,
) -> Result<HostCallResult, Box<dyn Error>> {
    let vm = VMStateBuilder::builder()
        .with_gas_counter(100_000)
        .with_reg(7, mode)
        .with_reg(8, id)
        .build();
    Ok(RefineHostFunction::<MockStateManager>::host_expunge(
        &vm, context,
    )?)
}

/// Runs `expunge` on an inner VM.
fn expunge_inner_pvm(
    context: &mut InvocationContext<MockStateManager>,
    inner_pvm_id: usize,
) -> Result<HostCallResult, Box<dyn Error>> {
    expunge(context, 0, inner_pvm_id as RegValue)
}

/// Runs `expunge` on a program module.
fn expunge_module(
    context: &mut InvocationContext<MockStateManager>,
    module_handle: usize,
) -> Result<HostCallResult, Box<dyn Error>> {
    expunge(context, 1, module_handle as RegValue)
}

/// Runs `pages` on inner VM 0 with the page offset `p`, the page count `c` and the mode `r`.
fn pages(
    context: &mut InvocationContext<MockStateManager>,
    page_offset: RegValue,
    pages_count: RegValue,
    mode: RegValue,
) -> Result<HostCallResult, Box<dyn Error>> {
    let vm = VMStateBuilder::builder()
        .with_gas_counter(SignedGas::MAX)
        .with_reg(7, 0u64)
        .with_reg(8, page_offset)
        .with_reg(9, pages_count)
        .with_reg(10, mode)
        .build();
    Ok(RefineHostFunction::<MockStateManager>::host_pages(
        &vm, context,
    )?)
}

/// Creates inner VM 0 through `machine` with no pages allocated.
fn machine_context(program: &[u8]) -> Result<InvocationContext<MockStateManager>, Box<dyn Error>> {
    let mut context = InvocationContextBuilder::refine_context_builder()
        .with_program_modules(program_modules(program, 1)?)
        .build();
    assert_eq!(
        machine(&mut context, 0, 0)?,
        continue_result(0, MACHINE_GAS)
    );
    Ok(context)
}

/// Transfers octets between the host and inner VM 0.
fn peek_or_poke(
    context: &mut InvocationContext<MockStateManager>,
    is_peek: bool,
    inner_offset: RegValue,
    bytes: &[u8],
) -> Result<(HostCallResult, Vec<u8>), Box<dyn Error>> {
    let mut vm = VMStateBuilder::builder()
        .with_gas_counter(100_000)
        .with_reg(7, 0u64)
        .with_reg(8, READABLE_PAGE_OFFSET)
        .with_reg(9, inner_offset)
        .with_reg(10, bytes.len() as RegValue)
        .with_mem_data(READABLE_PAGE_OFFSET, bytes)?
        .with_mem_writable_range(
            READABLE_PAGE_OFFSET..READABLE_PAGE_OFFSET + PAGE_SIZE as MemAddress,
        )?
        .build();
    let result = if is_peek {
        RefineHostFunction::<MockStateManager>::host_peek(&vm, context)?
    } else {
        RefineHostFunction::<MockStateManager>::host_poke(&vm, context)?
    };
    VMStateMutator::apply_host_call_state_change(&mut vm, &result.vm_change)?;
    Ok((
        result,
        vm.memory.read_bytes(READABLE_PAGE_OFFSET, bytes.len())?,
    ))
}

fn poke(
    context: &mut InvocationContext<MockStateManager>,
    inner_offset: RegValue,
    bytes: &[u8],
) -> Result<RegValue, Box<dyn Error>> {
    let (result, _) = peek_or_poke(context, false, inner_offset, bytes)?;
    assert_eq!(result.exit_reason, ExitReason::Continue);
    Ok(result.vm_change.r7_write.ok_or("poke returned no code")?)
}

fn peek(
    context: &mut InvocationContext<MockStateManager>,
    inner_offset: RegValue,
    expected_code: RegValue,
    expected_bytes: &[u8],
) -> Result<(), Box<dyn Error>> {
    let (result, bytes) =
        peek_or_poke(context, true, inner_offset, &vec![9; expected_bytes.len()])?;
    assert_eq!(result.exit_reason, ExitReason::Continue);
    assert_eq!(result.vm_change.r7_write, Some(expected_code));
    assert_eq!(bytes, expected_bytes);
    Ok(())
}

mod compile_tests {
    use super::*;

    const OTHER_SERVICE_ID: ServiceId = 2;

    /// Arguments of `compile` in `r7` to `r11`.
    #[derive(Clone, Copy)]
    struct CompileArgs {
        mode: RegValue,
        mem_offset: RegValue,
        size: RegValue,
        preimage_offset: RegValue,
        service_id: RegValue,
    }

    impl CompileArgs {
        fn from_memory(size: usize) -> Self {
            Self {
                mode: 0,
                mem_offset: READABLE_PAGE_OFFSET as RegValue,
                size: size as RegValue,
                preimage_offset: 0,
                service_id: RegValue::MAX,
            }
        }

        fn from_preimage(preimage_offset: usize, size: usize, service_id: RegValue) -> Self {
            Self {
                mode: 1,
                mem_offset: READABLE_PAGE_OFFSET as RegValue,
                size: size as RegValue,
                preimage_offset: preimage_offset as RegValue,
                service_id,
            }
        }

        fn vm_state(
            &self,
            readable_page_data: &[u8],
            gas_counter: SignedGas,
        ) -> Result<VMState, Box<dyn Error>> {
            Ok(VMStateBuilder::builder()
                .with_gas_counter(gas_counter)
                .with_reg(7, self.mode)
                .with_reg(8, self.mem_offset)
                .with_reg(9, self.size)
                .with_reg(10, self.preimage_offset)
                .with_reg(11, self.service_id)
                .with_mem_data(READABLE_PAGE_OFFSET, readable_page_data)?
                .with_mem_readable_range(
                    READABLE_PAGE_OFFSET..READABLE_PAGE_OFFSET + PAGE_SIZE as MemAddress,
                )?
                .build())
        }
    }

    /// Runs `compile` from memory on `program_code`.
    async fn compile_from_memory(
        context: &mut InvocationContext<MockStateManager>,
        program_code: &[u8],
    ) -> Result<HostCallResult, Box<dyn Error>> {
        compile(
            context,
            CompileArgs::from_memory(program_code.len()),
            program_code,
        )
        .await
    }

    /// Runs `compile` with `readable_page_data` at the start of the only readable page.
    async fn compile(
        context: &mut InvocationContext<MockStateManager>,
        args: CompileArgs,
        readable_page_data: &[u8],
    ) -> Result<HostCallResult, Box<dyn Error>> {
        compile_from_host_gas(context, args, readable_page_data, 100_000).await
    }

    /// Runs `compile` from a host VM with `gas_counter`.
    async fn compile_from_host_gas(
        context: &mut InvocationContext<MockStateManager>,
        args: CompileArgs,
        readable_page_data: &[u8],
        gas_counter: SignedGas,
    ) -> Result<HostCallResult, Box<dyn Error>> {
        Ok(RefineHostFunction::<MockStateManager>::host_compile(
            REFINE_SERVICE_ID,
            &args.vm_state(readable_page_data, gas_counter)?,
            context,
            Arc::new(state_provider()),
        )
        .await?)
    }

    /// Two accounts whose historical preimages of `PREIMAGE_HASH` hold a program after two other octets.
    fn state_provider() -> MockStateManager {
        let preimage = |program: &[u8]| [&[0xFF, 0xFF], program].concat();
        MockStateManager::builder()
            .with_empty_account(REFINE_SERVICE_ID)
            .with_historical_preimage(
                REFINE_SERVICE_ID,
                LOOKUP_ANCHOR_TIMESLOT,
                PREIMAGE_HASH,
                preimage(&SINGLE_TRAP),
            )
            .with_empty_account(OTHER_SERVICE_ID)
            .with_historical_preimage(
                OTHER_SERVICE_ID,
                LOOKUP_ANCHOR_TIMESLOT,
                PREIMAGE_HASH,
                preimage(&ECALLI_THEN_TRAP),
            )
    }

    fn context_with_modules(
        module_count: usize,
    ) -> Result<InvocationContext<MockStateManager>, Box<dyn Error>> {
        Ok(InvocationContextBuilder::refine_context_builder()
            .with_lookup_anchor_timeslot(LOOKUP_ANCHOR_TIMESLOT)
            .with_program_modules(program_modules(&SINGLE_TRAP, module_count)?)
            .build())
    }

    fn module_count(context: &mut InvocationContext<MockStateManager>) -> usize {
        context.get_refine_x().unwrap().program_modules.len()
    }

    /// Returns the instruction data `c` of the module.
    fn module_instructions(
        context: &mut InvocationContext<MockStateManager>,
        module_handle: usize,
    ) -> Vec<u8> {
        context.get_refine_x().unwrap().program_modules[&module_handle]
            .program_state
            .instructions
            .clone()
    }

    #[tokio::test]
    async fn test_compile_from_memory_successful() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let mut context = context_with_modules(1)?;

        let res = compile_from_memory(&mut context, &ECALLI_THEN_TRAP).await?;

        let gas = COMPILE_FROM_MEMORY_BASE_GAS
            + memory_sized_gas(
                COMPILE_FROM_MEMORY_GAS_PER_1024_OCTETS,
                ECALLI_THEN_TRAP.len() as RegValue,
            );
        assert_eq!(res, continue_result(1, gas));
        assert_eq!(module_instructions(&mut context, 1), vec![10, 0, 0]);
        Ok(())
    }

    #[tokio::test]
    async fn test_compile_from_historical_preimage_successful() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        // A size past the end of the preimage is cut down to it, but is charged in full.
        // Only the 32 octets of the hash have to be readable, not the size.
        let size = PAGE_SIZE + 1;
        let gas = COMPILE_FROM_PREIMAGE_BASE_GAS
            + memory_sized_gas(COMPILE_FROM_PREIMAGE_GAS_PER_1024_OCTETS, size as RegValue);

        for (service_id, expected_instructions) in [
            (RegValue::MAX, vec![0]),
            (OTHER_SERVICE_ID as RegValue, vec![10, 0, 0]),
        ] {
            let mut context = context_with_modules(0)?;
            let args = CompileArgs::from_preimage(2, size, service_id);
            let res = compile(&mut context, args, &*PREIMAGE_HASH).await?;
            assert_eq!(res, continue_result(0, gas));
            assert_eq!(module_instructions(&mut context, 0), expected_instructions);
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_compile_takes_exact_preimage_range() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let program_size = SINGLE_TRAP.len();
        // One octet short at either end leaves an invalid program
        for (preimage_offset, size, is_valid_program) in [
            (2, program_size, true),
            (2, program_size - 1, false),
            (3, program_size, false),
        ] {
            let mut context = context_with_modules(0)?;
            let args = CompileArgs::from_preimage(preimage_offset, size, RegValue::MAX);
            let res = compile(&mut context, args, &*PREIMAGE_HASH).await?;
            let r7 = if is_valid_program {
                0
            } else {
                HostCallReturnCode::HUH as RegValue
            };
            assert_eq!(res.vm_change.r7_write, Some(r7));
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_compile_none_without_historical_preimage() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let unknown_hash = Hash32::new([8; 32]);
        for (description, service_id, lookup_anchor_timeslot, preimage_hash) in [
            ("unknown account", 3, LOOKUP_ANCHOR_TIMESLOT, PREIMAGE_HASH),
            (
                "account id of `2^32 + 1`, whose low 32 bits name the refining service",
                (1 << 32) + REFINE_SERVICE_ID as RegValue,
                LOOKUP_ANCHOR_TIMESLOT,
                PREIMAGE_HASH,
            ),
            (
                "unknown preimage",
                RegValue::MAX,
                LOOKUP_ANCHOR_TIMESLOT,
                unknown_hash,
            ),
            (
                "preimage unavailable at the lookup anchor",
                RegValue::MAX,
                LOOKUP_ANCHOR_TIMESLOT + 1,
                PREIMAGE_HASH,
            ),
        ] {
            let mut context = InvocationContextBuilder::refine_context_builder()
                .with_lookup_anchor_timeslot(lookup_anchor_timeslot)
                .build();
            let args = CompileArgs::from_preimage(2, SINGLE_TRAP.len(), service_id);
            let res = compile(&mut context, args, &*preimage_hash).await?;
            assert_eq!(
                res,
                continue_result(
                    HostCallReturnCode::NONE as RegValue,
                    compile_gas(args.mode, args.size)
                ),
                "{description}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_compile_panics_on_unreadable_memory() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let unreadable_page_offset = READABLE_PAGE_OFFSET as RegValue + PAGE_SIZE as RegValue;
        let from_memory = CompileArgs::from_memory(SINGLE_TRAP.len());
        let from_preimage = CompileArgs::from_preimage(2, SINGLE_TRAP.len(), RegValue::MAX);
        for (description, args) in [
            (
                "last octet of the program",
                CompileArgs {
                    mem_offset: unreadable_page_offset - from_memory.size + 1,
                    ..from_memory
                },
            ),
            (
                "program at `2^32`",
                CompileArgs {
                    mem_offset: OFFSET_BEYOND_MEMORY,
                    ..from_memory
                },
            ),
            (
                "last octet of the preimage hash",
                CompileArgs {
                    mem_offset: unreadable_page_offset - 31,
                    ..from_preimage
                },
            ),
            (
                "preimage hash of a lookup without an account",
                CompileArgs {
                    mem_offset: unreadable_page_offset,
                    service_id: 3,
                    ..from_preimage
                },
            ),
        ] {
            let mut context = context_with_modules(0)?;
            let res = compile(&mut context, args, &SINGLE_TRAP).await?;
            assert_eq!(
                res,
                HostCallResult::panic_with_gas(compile_gas(args.mode, args.size)),
                "{description}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_compile_huh_without_valid_program() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        for (description, args, readable_page_data) in [
            (
                "`deblob` fails on the program",
                CompileArgs::from_memory(SINGLE_UNLIKELY.len()),
                &SINGLE_UNLIKELY[..],
            ),
            (
                "empty program, since an empty range is readable at `2^32`",
                CompileArgs {
                    mem_offset: OFFSET_BEYOND_MEMORY,
                    ..CompileArgs::from_memory(0)
                },
                &SINGLE_TRAP[..],
            ),
            (
                "empty program, since the offset is past the preimage",
                CompileArgs::from_preimage(1024, SINGLE_TRAP.len(), RegValue::MAX),
                &*PREIMAGE_HASH,
            ),
            (
                "unknown mode, which reads no memory",
                CompileArgs {
                    mode: 2,
                    mem_offset: OFFSET_BEYOND_MEMORY,
                    ..CompileArgs::from_memory(SINGLE_TRAP.len())
                },
                &SINGLE_TRAP[..],
            ),
            (
                "unknown mode of `2^32`, whose low 32 bits are the mode 0",
                CompileArgs {
                    mode: 1 << 32,
                    ..CompileArgs::from_memory(SINGLE_TRAP.len())
                },
                &SINGLE_TRAP[..],
            ),
        ] {
            let mut context = context_with_modules(0)?;
            let res = compile(&mut context, args, readable_page_data).await?;
            assert_eq!(
                res,
                continue_result(
                    HostCallReturnCode::HUH as RegValue,
                    compile_gas(args.mode, args.size)
                ),
                "{description}"
            );
            assert_eq!(module_count(&mut context), 0, "{description}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_compile_oog_one_gas_short() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let from_memory = CompileArgs::from_memory(SINGLE_TRAP.len());
        let from_preimage = CompileArgs::from_preimage(2, SINGLE_TRAP.len(), RegValue::MAX);
        for (args, readable_page_data) in [
            (from_memory, &SINGLE_TRAP[..]),
            (from_preimage, &*PREIMAGE_HASH),
        ] {
            let mut context = context_with_modules(0)?;
            let gas = compile_gas(args.mode, args.size);

            // One gas short consumes the remaining gas and compiles nothing
            let gas_counter = gas as SignedGas - 1;
            let res =
                compile_from_host_gas(&mut context, args, readable_page_data, gas_counter).await?;
            assert_eq!(res, HostCallResult::out_of_gas_with_gas(gas - 1));
            assert_eq!(module_count(&mut context), 0);

            let gas_counter = gas as SignedGas;
            let res =
                compile_from_host_gas(&mut context, args, readable_page_data, gas_counter).await?;
            assert_eq!(res, continue_result(0, gas));
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_compile_full_at_module_handle_limit() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let mut context = context_with_modules(MAX_MODULE_HANDLES_IN_USE - 1)?;
        // Two inner VMs of module 5 use its handle once more each, which does not count again
        machine(&mut context, 5, 0)?;
        machine(&mut context, 5, 0)?;

        let gas = compile_gas(0, SINGLE_TRAP.len() as RegValue);
        let full_result = continue_result(HostCallReturnCode::FULL as RegValue, gas);
        let res = compile_from_memory(&mut context, &SINGLE_TRAP).await?;
        assert_eq!(
            res,
            continue_result(MAX_MODULE_HANDLES_IN_USE as RegValue - 1, gas)
        );
        let res = compile_from_memory(&mut context, &SINGLE_TRAP).await?;
        assert_eq!(res, full_result, "every handle has a module");

        // Handle 5 stays in use until no inner VM holds it
        expunge_module(&mut context, 5)?;
        let res = compile_from_memory(&mut context, &SINGLE_TRAP).await?;
        assert_eq!(res, full_result, "two inner VMs hold handle 5");
        expunge_inner_pvm(&mut context, 0)?;
        let res = compile_from_memory(&mut context, &SINGLE_TRAP).await?;
        assert_eq!(res, full_result, "one inner VM holds handle 5");
        expunge_inner_pvm(&mut context, 1)?;
        let res = compile_from_memory(&mut context, &SINGLE_TRAP).await?;
        assert_eq!(res, continue_result(5, gas));
        assert_eq!(module_count(&mut context), MAX_MODULE_HANDLES_IN_USE);
        Ok(())
    }

    #[tokio::test]
    async fn test_compile_full_precedes_mem_not_readable_panic() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let mut context = context_with_modules(MAX_MODULE_HANDLES_IN_USE)?;
        let args = CompileArgs {
            mem_offset: OFFSET_BEYOND_MEMORY,
            ..CompileArgs::from_memory(SINGLE_TRAP.len())
        };

        let res = compile(&mut context, args, &SINGLE_TRAP).await?;
        assert_eq!(
            res,
            continue_result(
                HostCallReturnCode::FULL as RegValue,
                compile_gas(args.mode, args.size)
            )
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_compile_reuses_smallest_handle_not_in_use() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        // Modules of handles 0, 1 and 2, and an inner VM of module 0
        let mut context = context_with_modules(3)?;
        machine(&mut context, 0, 0)?;
        expunge_module(&mut context, 0)?;
        expunge_module(&mut context, 1)?;

        // The inner VM holds handle 0, so `compile` skips it and `machine` does not know it
        let gas = compile_gas(0, SINGLE_TRAP.len() as RegValue);
        let res = compile_from_memory(&mut context, &SINGLE_TRAP).await?;
        assert_eq!(res, continue_result(1, gas));
        let res = compile_from_memory(&mut context, &SINGLE_TRAP).await?;
        assert_eq!(res, continue_result(3, gas));
        let res = machine(&mut context, 0, 0)?;
        assert_eq!(
            res,
            continue_result(HostCallReturnCode::WHO as RegValue, MACHINE_GAS)
        );

        // Expunging the inner VM frees handle 0
        expunge_inner_pvm(&mut context, 0)?;
        let res = compile_from_memory(&mut context, &SINGLE_TRAP).await?;
        assert_eq!(res, continue_result(0, gas));
        Ok(())
    }
}

mod machine_tests {
    use super::*;

    /// Handle of the module that `machine` instantiates. The module of handle 0 is another program
    const MODULE_HANDLE: usize = 1;

    /// Builds a refine context with modules 0 (`ECALLI_THEN_TRAP`) and `MODULE_HANDLE` (`program_code`).
    fn context_with_inner_pvms(
        program_code: &[u8],
        inner_pvm_count: usize,
    ) -> Result<InvocationContext<MockStateManager>, Box<dyn Error>> {
        Ok(InvocationContextBuilder::refine_context_builder()
            .with_program_modules(vec![
                ProgramModule::compile(&ECALLI_THEN_TRAP)?,
                ProgramModule::compile(program_code)?,
            ])
            .with_inner_pvm_instances(vec![inner_pvm(program_code)?; inner_pvm_count])
            .build())
    }

    fn error_result(code: HostCallReturnCode) -> HostCallResult {
        continue_result(code as RegValue, MACHINE_GAS)
    }

    #[test]
    fn test_machine_successful_below_inner_pvm_limit() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let mut context = context_with_inner_pvms(&SINGLE_TRAP, MAX_INNER_PVM_INSTANCES - 1)?;

        // Check host-call result
        let res = machine(&mut context, MODULE_HANDLE as RegValue, 0)?;
        let new_inner_pvm_id = MAX_INNER_PVM_INSTANCES - 1;
        assert_eq!(
            res,
            continue_result(new_inner_pvm_id as RegValue, MACHINE_GAS)
        );

        // Check inner VMs after host-call
        let x = context.get_refine_x().unwrap();
        assert_eq!(x.pvm_instances.len(), MAX_INNER_PVM_INSTANCES);
        let new_inner_pvm = x.pvm_instances.get(&new_inner_pvm_id).unwrap();
        // The program of the module is a single `trap`
        assert_eq!(new_inner_pvm.program_state.instructions, vec![0]);
        assert_eq!(new_inner_pvm.pc, 0);
        assert_eq!(new_inner_pvm.module_handle, MODULE_HANDLE);
        Ok(())
    }

    #[test]
    fn test_machine_starts_at_initial_pc() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        // `trap` follows `ecalli 0` at 2
        let mut context = context_with_inner_pvms(&ECALLI_THEN_TRAP, 0)?;

        let res = machine(&mut context, MODULE_HANDLE as RegValue, 2)?;
        assert_eq!(res, continue_result(0, MACHINE_GAS));
        assert_eq!(context.get_refine_x().unwrap().pvm_instances[&0].pc, 2);
        Ok(())
    }

    #[test]
    fn test_machine_reuses_smallest_free_id() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        // Inner VMs of ids 0, 1, 2 and 3
        let mut context = context_with_inner_pvms(&SINGLE_TRAP, 4)?;

        // Free ids 2 and 0, in that order
        for expunged_inner_pvm_id in [2, 0] {
            expunge_inner_pvm(&mut context, expunged_inner_pvm_id)?;
        }

        // Each `machine` takes the smallest free id, which is 4 once ids 0 to 3 are held
        for new_inner_pvm_id in [0, 2, 4] {
            let res = machine(&mut context, MODULE_HANDLE as RegValue, 0)?;
            assert_eq!(res, continue_result(new_inner_pvm_id, MACHINE_GAS));
        }
        Ok(())
    }

    #[test]
    fn test_machine_full_at_inner_pvm_limit() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let mut context = context_with_inner_pvms(&SINGLE_TRAP, MAX_INNER_PVM_INSTANCES)?;

        // Check host-call result
        let res = machine(&mut context, MODULE_HANDLE as RegValue, 0)?;
        assert_eq!(res, error_result(HostCallReturnCode::FULL));

        // Check inner VMs after host-call
        let x = context.get_refine_x().unwrap();
        assert_eq!(x.pvm_instances.len(), MAX_INNER_PVM_INSTANCES);
        Ok(())
    }

    #[test]
    fn test_machine_full_precedes_who() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let mut context = context_with_inner_pvms(&SINGLE_TRAP, MAX_INNER_PVM_INSTANCES)?;

        let res = machine(&mut context, MODULE_HANDLE as RegValue + 1, 0)?;
        assert_eq!(res, error_result(HostCallReturnCode::FULL));
        Ok(())
    }

    #[test]
    fn test_machine_full_precedes_huh() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let mut context = context_with_inner_pvms(&SINGLE_TRAP, MAX_INNER_PVM_INSTANCES)?;

        let res = machine(&mut context, MODULE_HANDLE as RegValue, 1)?;
        assert_eq!(res, error_result(HostCallReturnCode::FULL));
        Ok(())
    }

    #[test]
    fn test_machine_who_on_unknown_module_handle() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let mut context = context_with_inner_pvms(&SINGLE_TRAP, 0)?;

        // The second handle keeps `MODULE_HANDLE` in its low 32 bits
        for module_handle in [
            MODULE_HANDLE as RegValue + 1,
            (1 << 32) + MODULE_HANDLE as RegValue,
        ] {
            let res = machine(&mut context, module_handle, 0)?;
            assert_eq!(res, error_result(HostCallReturnCode::WHO));
        }
        assert!(context.get_refine_x().unwrap().pvm_instances.is_empty());
        Ok(())
    }

    #[test]
    fn test_machine_oog_one_gas_short() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let mut context = context_with_inner_pvms(&SINGLE_TRAP, 0)?;
        let module_handle = MODULE_HANDLE as RegValue;

        // One gas short consumes the remaining gas and creates no inner VM
        let gas_counter = MACHINE_GAS as SignedGas - 1;
        let res = machine_from_host_gas(&mut context, module_handle, 0, gas_counter)?;
        assert_eq!(res, HostCallResult::out_of_gas_with_gas(MACHINE_GAS - 1));
        assert!(context.get_refine_x().unwrap().pvm_instances.is_empty());

        let gas_counter = MACHINE_GAS as SignedGas;
        let res = machine_from_host_gas(&mut context, module_handle, 0, gas_counter)?;
        assert_eq!(res, continue_result(0, MACHINE_GAS));
        Ok(())
    }

    #[test]
    fn test_machine_huh_on_initial_pc_without_instruction() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        // The single `trap` is at 0, so 1 and `2^32` are past the instruction data
        let mut context = context_with_inner_pvms(&SINGLE_TRAP, 0)?;

        for initial_pc in [1, 1 << 32] {
            let res = machine(&mut context, MODULE_HANDLE as RegValue, initial_pc)?;
            assert_eq!(res, error_result(HostCallReturnCode::HUH));
        }
        assert!(context.get_refine_x().unwrap().pvm_instances.is_empty());
        Ok(())
    }

    #[test]
    fn test_machine_huh_on_initial_pc_at_argument_octet() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        // `trap` with an argument octet, so index 1 is inside `c` but not an opcode
        let mut context = context_with_inner_pvms(&[0, 0, 2, 0, 0, 1], 0)?;

        let res = machine(&mut context, MODULE_HANDLE as RegValue, 1)?;
        assert_eq!(res, error_result(HostCallReturnCode::HUH));
        Ok(())
    }
}

mod expunge_tests {
    use super::*;

    /// Builds a refine context with module 0 and an inner VM of it at pc 2, whose id is 0.
    fn context_with_module_and_inner_pvm(
    ) -> Result<InvocationContext<MockStateManager>, Box<dyn Error>> {
        let mut context = InvocationContextBuilder::refine_context_builder()
            .with_program_modules(program_modules(&ECALLI_THEN_TRAP, 1)?)
            .build();
        machine(&mut context, 0, 2)?;
        Ok(context)
    }

    #[test]
    fn test_expunge_inner_vm_returns_pc_and_keeps_module() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let mut context = context_with_module_and_inner_pvm()?;

        let res = expunge_inner_pvm(&mut context, 0)?;
        assert_eq!(res, continue_result(2, EXPUNGE_GAS));
        let x = context.get_refine_x().unwrap();
        assert!(x.pvm_instances.is_empty());
        assert!(x.program_modules.contains_key(&0));
        Ok(())
    }

    #[test]
    fn test_expunge_module_returns_ok_and_keeps_inner_vm() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let mut context = context_with_module_and_inner_pvm()?;

        let res = expunge_module(&mut context, 0)?;
        assert_eq!(
            res,
            continue_result(HostCallReturnCode::OK as RegValue, EXPUNGE_GAS)
        );
        let x = context.get_refine_x().unwrap();
        assert!(x.program_modules.is_empty());
        assert!(x.pvm_instances.contains_key(&0));
        Ok(())
    }

    #[test]
    fn test_expunge_errors() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let mut context = context_with_module_and_inner_pvm()?;

        for (description, mode, id, expected_code) in [
            ("unknown inner VM", 0, 1, HostCallReturnCode::WHO),
            ("unknown module", 1, 1, HostCallReturnCode::WHO),
            ("unknown mode and id", 2, 1, HostCallReturnCode::HUH),
            (
                "unknown mode of `2^32`, whose low 32 bits are the mode 0",
                1 << 32,
                0,
                HostCallReturnCode::HUH,
            ),
        ] {
            let res = expunge(&mut context, mode, id)?;
            assert_eq!(
                res,
                continue_result(expected_code as RegValue, EXPUNGE_GAS),
                "{description}"
            );
        }
        Ok(())
    }
}

mod pages_tests {
    use super::*;

    #[test]
    fn test_pages_modes_and_atomic_failures() -> Result<(), Box<dyn Error>> {
        let mut context = machine_context(&SINGLE_TRAP)?;
        let p = 16u64;
        let address = p * PAGE_SIZE as RegValue;
        let boundary = address + PAGE_SIZE as RegValue - 1;
        let ok = HostCallReturnCode::OK as RegValue;
        let oob = HostCallReturnCode::OOB as RegValue;
        let huh = HostCallReturnCode::HUH as RegValue;

        peek(&mut context, address, oob, &[9])?;
        assert_eq!(
            pages(&mut context, p, 1, 2)?,
            continue_result(ok, pages_gas(2, 1))
        );
        assert_eq!(poke(&mut context, boundary, &[7])?, ok);
        // Changing permissions over a mixture of mapped and unmapped pages changes neither.
        for mode in [3, 4] {
            assert_eq!(
                pages(&mut context, p, 2, mode)?,
                continue_result(huh, pages_gas(mode, 2))
            );
            peek(&mut context, boundary, ok, &[7])?;
            peek(&mut context, boundary + 1, oob, &[9])?;
            assert_eq!(poke(&mut context, boundary, &[7])?, ok);
        }
        assert_eq!(poke(&mut context, boundary, &[8])?, ok);
        assert_eq!(
            pages(&mut context, p + 1, 1, 1)?,
            continue_result(ok, pages_gas(1, 1))
        );
        // The following page is zero-filled and readable. A write crossing into it fails atomically.
        peek(&mut context, boundary, ok, &[8, 0])?;
        assert_eq!(poke(&mut context, boundary, &[4, 5])?, oob);
        peek(&mut context, boundary, ok, &[8, 0])?;

        // Modes 3 and 4 preserve values, whereas modes 1, 2 and 0 clear them.
        assert_eq!(
            pages(&mut context, p, 2, 3)?,
            continue_result(ok, pages_gas(3, 2))
        );
        assert_eq!(poke(&mut context, boundary, &[4])?, oob);
        assert_eq!(
            pages(&mut context, p, 2, 4)?,
            continue_result(ok, pages_gas(4, 2))
        );
        peek(&mut context, boundary, ok, &[8, 0])?;
        assert_eq!(poke(&mut context, boundary, &[4, 5])?, ok);
        assert_eq!(
            pages(&mut context, p, 1, 1)?,
            continue_result(ok, pages_gas(1, 1))
        );
        peek(&mut context, boundary, ok, &[0, 5])?;
        assert_eq!(
            pages(&mut context, p + 1, 1, 3)?,
            continue_result(ok, pages_gas(3, 1))
        );
        assert_eq!(
            pages(&mut context, p + 1, 1, 2)?,
            continue_result(ok, pages_gas(2, 1))
        );
        peek(&mut context, boundary, ok, &[0, 0])?;
        assert_eq!(poke(&mut context, boundary + 1, &[6])?, ok);
        assert_eq!(
            pages(&mut context, p + 1, 1, 3)?,
            continue_result(ok, pages_gas(3, 1))
        );
        assert_eq!(
            pages(&mut context, p + 1, 1, 0)?,
            continue_result(ok, pages_gas(0, 1))
        );
        peek(&mut context, boundary + 1, oob, &[9])?;
        assert_eq!(
            pages(&mut context, p + 1, 1, 4)?,
            continue_result(huh, pages_gas(4, 1))
        );
        assert_eq!(
            pages(&mut context, p + 1, 1, 2)?,
            continue_result(ok, pages_gas(2, 1))
        );
        peek(&mut context, boundary + 1, ok, &[0])?;
        Ok(())
    }

    #[test]
    fn test_pages_large_range_and_address_bounds() -> Result<(), Box<dyn Error>> {
        let mut context = machine_context(&SINGLE_TRAP)?;
        let p = 16u64;
        let page_end = (MEMORY_SIZE / PAGE_SIZE - 1) as RegValue;
        let last_address = page_end * PAGE_SIZE as RegValue - 1;
        let c = page_end - p;
        let ok = HostCallReturnCode::OK as RegValue;
        let huh = HostCallReturnCode::HUH as RegValue;
        let oob = HostCallReturnCode::OOB as RegValue;
        assert_eq!(
            pages(&mut context, p, c, 1)?,
            continue_result(ok, pages_gas(1, c))
        );
        peek(&mut context, last_address, ok, &[0])?;
        peek(&mut context, last_address, oob, &[9, 9])?;
        peek(&mut context, u32::MAX as RegValue + 1, oob, &[9])?;
        assert_eq!(
            pages(&mut context, page_end, 0, 4)?,
            continue_result(ok, pages_gas(4, 0))
        );
        assert_eq!(
            pages(&mut context, p - 1, 0, 4)?,
            continue_result(huh, pages_gas(4, 0))
        );
        assert_eq!(
            pages(&mut context, p, c, 0)?,
            continue_result(ok, pages_gas(0, c))
        );
        peek(&mut context, last_address, oob, &[9])?;
        Ok(())
    }

    #[test]
    fn test_pages_huh_when_page_range_ends_past_memory() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let page_count_limit = ((1 << 32) / PAGE_SIZE) as RegValue;
        for (page_offset, description) in [
            (page_count_limit - 1, "ends at `2^32 / Z_P`"),
            (RegValue::MAX, "ends at `2^64`"),
        ] {
            for mode in 0..=4 {
                let mut context = InvocationContextBuilder::refine_context_builder()
                    .with_inner_pvm_instances(vec![inner_pvm(&SINGLE_TRAP)?])
                    .build();
                let res = pages(&mut context, page_offset, 1, mode)?;
                assert_eq!(
                    res,
                    continue_result(HostCallReturnCode::HUH as RegValue, pages_gas(mode, 1)),
                    "{description}, mode {mode}"
                );
            }
        }
        Ok(())
    }
}

mod invoke_tests {
    use super::*;
    use crate::host_functions::InnerPVMResultConstant;

    /// Offset of the 112-octet `invoke` argument, holding the encoded gas limit and registers
    const INVOKE_ARGUMENT_OFFSET: MemAddress = (INIT_ZONE_SIZE + PAGE_SIZE) as MemAddress;

    /// Page that `LOAD_STORE_THEN_TRAP` reads, unmapped in a new inner VM
    const LOADED_PAGE_ADDRESS: MemAddress = 0x20000;

    /// A program that loads `r0` from `0x20001`, stores `r0` to `0x20002`, then traps.
    const LOAD_STORE_THEN_TRAP: [u8; 18] = [
        0, 0, 13, 52, 0, 1, 0, 2, 0, 59, 0, 2, 0, 2, 0, 0, 0b01000001, 0b00010000,
    ];

    /// Returns the gas cost of the block that starts at 0.
    fn first_block_gas_cost(program_code: &[u8]) -> Result<UnsignedGas, Box<dyn Error>> {
        Ok(inner_pvm(program_code)?
            .program_state
            .basic_block_gas_cost_at(0)
            .ok_or("no block at 0")?)
    }

    fn context_with_inner_pvm(
        program_code: &[u8],
    ) -> Result<InvocationContext<MockStateManager>, Box<dyn Error>> {
        Ok(InvocationContextBuilder::refine_context_builder()
            .with_inner_pvm_instances(vec![inner_pvm(program_code)?])
            .build())
    }

    fn inner_pvm_0(context: &mut InvocationContext<MockStateManager>) -> &InnerPVM {
        context
            .get_refine_x()
            .unwrap()
            .pvm_instances
            .get(&0)
            .unwrap()
    }

    /// Runs `invoke` on inner VM 0 from a host VM with `gas_counter`, giving the inner VM `gas_limit` and zero registers.
    fn invoke_from_host_gas(
        context: &mut InvocationContext<MockStateManager>,
        gas_limit: UnsignedGas,
        gas_counter: SignedGas,
    ) -> Result<HostCallResult, Box<dyn Error>> {
        let mut invoke_argument = gas_limit.to_le_bytes().to_vec();
        invoke_argument.resize(112, 0);
        let vm = VMStateBuilder::builder()
            .with_gas_counter(gas_counter)
            .with_reg(7, 0u64)
            .with_reg(8, INVOKE_ARGUMENT_OFFSET)
            .with_mem_data(INVOKE_ARGUMENT_OFFSET, &invoke_argument)?
            .with_mem_writable_range(INVOKE_ARGUMENT_OFFSET..INVOKE_ARGUMENT_OFFSET + 112)?
            .build();
        Ok(RefineHostFunction::<MockStateManager>::host_invoke(
            &vm, context,
        )?)
    }

    /// Runs `invoke` on inner VM 0 with `gas_limit` and zero registers, and returns the result code in `r7` and the gas left in the inner VM.
    fn invoke(
        context: &mut InvocationContext<MockStateManager>,
        gas_limit: UnsignedGas,
    ) -> Result<(RegValue, UnsignedGas), Box<dyn Error>> {
        let res = invoke_from_host_gas(context, gas_limit, 100_000)?;
        let result_code = res
            .vm_change
            .r7_write
            .ok_or("invoke wrote no result code")?;
        let memory_write = res
            .vm_change
            .memory_write
            .as_ref()
            .ok_or("invoke wrote no result")?;
        let posterior_gas_limit =
            UnsignedGas::from_le_bytes(memory_write.write_data.as_slice()[..8].try_into()?);
        Ok((result_code, posterior_gas_limit))
    }

    #[test]
    fn test_invoke_keeps_gas_charged_flag_across_host_call() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let block_gas_cost = first_block_gas_cost(&ECALLI_THEN_TRAP)?;
        let mut context = context_with_inner_pvm(&ECALLI_THEN_TRAP)?;

        // The first `invoke` charges the block and stops at `ecalli`
        let (result_code, gas_limit) = invoke(&mut context, 1000)?;
        assert_eq!(result_code, InnerPVMResultConstant::HOST as RegValue);
        assert_eq!(gas_limit, 1000 - block_gas_cost);
        assert_eq!(inner_pvm_0(&mut context).pc, 2);
        assert!(inner_pvm_0(&mut context).is_basic_block_gas_charged);

        // Resuming at `trap` in the same block charges nothing, and the panic clears the flag (GP #588)
        let (result_code, gas_limit_after_panic) = invoke(&mut context, gas_limit)?;
        assert_eq!(result_code, InnerPVMResultConstant::PANIC as RegValue);
        assert_eq!(gas_limit_after_panic, gas_limit);
        assert_eq!(inner_pvm_0(&mut context).pc, 0);
        assert!(!inner_pvm_0(&mut context).is_basic_block_gas_charged);
        Ok(())
    }

    #[test]
    fn test_invoke_keeps_gas_charged_flag_across_page_fault() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let block_gas_cost = first_block_gas_cost(&LOAD_STORE_THEN_TRAP)?;
        let mut context = machine_context(&LOAD_STORE_THEN_TRAP)?;

        // The block is charged before `load_u8` faults at the page address, not the byte address.
        let result = invoke_from_host_gas(&mut context, 1000, 100_000)?;
        assert_eq!(
            result.vm_change.r7_write,
            Some(InnerPVMResultConstant::FAULT as RegValue)
        );
        assert_eq!(
            result.vm_change.r8_write,
            Some(LOADED_PAGE_ADDRESS as RegValue)
        );
        assert_eq!(
            result.vm_change.gas_charge,
            INVOKE_BASE_GAS + block_gas_cost
        );
        assert_eq!(inner_pvm_0(&mut context).pc, 0);
        assert!(inner_pvm_0(&mut context).is_basic_block_gas_charged);

        // Map the page and supply nonzero data with `poke` before resuming the charged block.
        let page_index = LOADED_PAGE_ADDRESS as RegValue / PAGE_SIZE as RegValue;
        assert_eq!(
            pages(&mut context, page_index, 1, 2)?.vm_change.r7_write,
            Some(HostCallReturnCode::OK as RegValue)
        );
        assert_eq!(
            poke(&mut context, LOADED_PAGE_ADDRESS as RegValue + 1, &[42])?,
            HostCallReturnCode::OK as RegValue
        );
        let gas_limit = u64::from_le_bytes(
            result.vm_change.memory_write.unwrap().write_data.as_slice()[..8].try_into()?,
        );
        assert_eq!(gas_limit, 1000 - block_gas_cost);
        let result = invoke_from_host_gas(&mut context, gas_limit, 100_000)?;
        assert_eq!(
            result.vm_change.r7_write,
            Some(InnerPVMResultConstant::PANIC as RegValue)
        );
        assert_eq!(result.vm_change.gas_charge, INVOKE_BASE_GAS);
        let write_data = result.vm_change.memory_write.unwrap().write_data;
        assert_eq!(
            u64::from_le_bytes(write_data.as_slice()[..8].try_into()?),
            gas_limit
        );
        assert_eq!(
            u64::from_le_bytes(write_data.as_slice()[8..16].try_into()?),
            42
        );
        peek(
            &mut context,
            LOADED_PAGE_ADDRESS as RegValue + 1,
            HostCallReturnCode::OK as RegValue,
            &[42, 42],
        )?;
        Ok(())
    }

    #[test]
    fn test_invoke_charges_block_only_with_enough_gas() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let block_gas_cost = first_block_gas_cost(&ECALLI_THEN_TRAP)?;
        let mut context = context_with_inner_pvm(&ECALLI_THEN_TRAP)?;

        // One gas short of the block cost leaves the gas limit, pc and flag unchanged
        let (result_code, gas_limit) = invoke(&mut context, block_gas_cost - 1)?;
        assert_eq!(result_code, InnerPVMResultConstant::OOG as RegValue);
        assert_eq!(gas_limit, block_gas_cost - 1);
        assert_eq!(inner_pvm_0(&mut context).pc, 0);
        assert!(!inner_pvm_0(&mut context).is_basic_block_gas_charged);

        // Exactly the block cost runs the block up to `ecalli`
        let (result_code, gas_limit) = invoke(&mut context, block_gas_cost)?;
        assert_eq!(result_code, InnerPVMResultConstant::HOST as RegValue);
        assert_eq!(gas_limit, 0);
        Ok(())
    }

    #[test]
    fn test_invoke_charges_base_gas_and_inner_gas_used() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let block_gas_cost = first_block_gas_cost(&ECALLI_THEN_TRAP)?;
        let mut context = context_with_inner_pvm(&ECALLI_THEN_TRAP)?;

        // `g = M_K + g_R` is charged and the inner VM's remaining gas `g_R'` is given back
        let res = invoke_from_host_gas(&mut context, 1000, 100_000)?;
        assert_eq!(res.exit_reason, ExitReason::Continue);
        assert_eq!(res.vm_change.gas_charge, INVOKE_BASE_GAS + block_gas_cost);
        Ok(())
    }

    #[test]
    fn test_invoke_oog_when_gas_counter_cannot_cover_inner_gas_limit() -> Result<(), Box<dyn Error>>
    {
        setup_tracing();
        let mut context = context_with_inner_pvm(&ECALLI_THEN_TRAP)?;

        let gas_counter = (INVOKE_BASE_GAS + 1000) as SignedGas - 1;
        let res = invoke_from_host_gas(&mut context, 1000, gas_counter)?;
        assert_eq!(res.exit_reason, ExitReason::OutOfGas);
        assert_eq!(res.vm_change.gas_charge, gas_counter as UnsignedGas);
        assert_eq!(inner_pvm_0(&mut context).pc, 0, "the inner VM does not run");
        Ok(())
    }
}

mod export_tests {
    use super::*;

    #[test]
    fn test_export_empty_segment_at_offset_beyond_memory() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let mut context = InvocationContextBuilder::refine_context_builder().build();
        let vm = VMStateBuilder::builder()
            .with_gas_counter(100_000)
            .with_reg(7, OFFSET_BEYOND_MEMORY)
            .with_reg(8, 0u64)
            .build();

        let res = RefineHostFunction::<MockStateManager>::host_export(&vm, &mut context)?;
        assert_eq!(res, continue_result(0, EXPORT_GAS));
        let export_segments = &context.get_refine_x().unwrap().export_segments;
        assert_eq!(export_segments.len(), 1);
        assert!(export_segments[0].iter().all(|&octet| octet == 0));
        Ok(())
    }
}

mod peek_poke_tests {
    use super::*;

    /// Runs `peek` or `poke` of size 0 on inner VM 0, with the host offset `r8` and the inner offset `r9`.
    /// Applies the result to the host VM, which must accept its write of no octets.
    fn peek_or_poke_empty_range(
        is_peek: bool,
        host_offset: RegValue,
        inner_offset: RegValue,
    ) -> Result<HostCallResult, Box<dyn Error>> {
        let mut context = InvocationContextBuilder::refine_context_builder()
            .with_inner_pvm_instances(vec![inner_pvm(&SINGLE_TRAP)?])
            .build();
        let mut vm = VMStateBuilder::builder()
            .with_gas_counter(100_000)
            .with_reg(7, 0u64)
            .with_reg(8, host_offset)
            .with_reg(9, inner_offset)
            .with_reg(10, 0u64)
            .build();
        let res = if is_peek {
            RefineHostFunction::<MockStateManager>::host_peek(&vm, &mut context)?
        } else {
            RefineHostFunction::<MockStateManager>::host_poke(&vm, &mut context)?
        };
        VMStateMutator::apply_host_call_state_change(&mut vm, &res.vm_change)?;
        Ok(res)
    }

    #[test]
    fn test_peek_and_poke_empty_range_at_offset_beyond_memory() -> Result<(), Box<dyn Error>> {
        setup_tracing();
        for (is_peek, gas) in [(true, PEEK_BASE_GAS), (false, POKE_BASE_GAS)] {
            for (host_offset, inner_offset) in [
                (OFFSET_BEYOND_MEMORY, INIT_ZONE_SIZE as RegValue),
                (INIT_ZONE_SIZE as RegValue, OFFSET_BEYOND_MEMORY),
            ] {
                let res = peek_or_poke_empty_range(is_peek, host_offset, inner_offset)?;
                let case = format!(
                    "peek {is_peek}, host offset {host_offset}, inner offset {inner_offset}"
                );
                assert_eq!(res.exit_reason, ExitReason::Continue, "{case}");
                assert_eq!(
                    res.vm_change.r7_write,
                    Some(HostCallReturnCode::OK as RegValue),
                    "{case}"
                );
                assert_eq!(res.vm_change.gas_charge, gas, "{case}");
            }
        }
        Ok(())
    }
}

mod historical_lookup_tests {
    use super::*;

    #[tokio::test]
    async fn test_historical_lookup_empty_range_at_offset_beyond_memory(
    ) -> Result<(), Box<dyn Error>> {
        setup_tracing();
        let preimage = vec![1, 2, 3];
        let state_provider = Arc::new(
            MockStateManager::builder()
                .with_empty_account(REFINE_SERVICE_ID)
                .with_historical_preimage(
                    REFINE_SERVICE_ID,
                    LOOKUP_ANCHOR_TIMESLOT,
                    PREIMAGE_HASH,
                    preimage.clone(),
                ),
        );
        let mut context = InvocationContextBuilder::refine_context_builder()
            .with_lookup_anchor_timeslot(LOOKUP_ANCHOR_TIMESLOT)
            .build();
        let vm = VMStateBuilder::builder()
            .with_gas_counter(100_000)
            .with_reg(7, RegValue::MAX)
            .with_reg(8, READABLE_PAGE_OFFSET)
            .with_reg(9, OFFSET_BEYOND_MEMORY)
            .with_reg(10, 0u64)
            .with_reg(11, 0u64)
            .with_mem_data(READABLE_PAGE_OFFSET, &*PREIMAGE_HASH)?
            .with_mem_readable_range(
                READABLE_PAGE_OFFSET..READABLE_PAGE_OFFSET + PREIMAGE_HASH.len() as MemAddress,
            )?
            .build();

        let res = RefineHostFunction::<MockStateManager>::host_historical_lookup(
            REFINE_SERVICE_ID,
            &vm,
            &mut context,
            state_provider,
        )
        .await?;
        assert_eq!(res.exit_reason, ExitReason::Continue);
        assert_eq!(res.vm_change.r7_write, Some(preimage.len() as RegValue));
        Ok(())
    }
}

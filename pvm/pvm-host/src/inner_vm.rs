use fr_pvm_core::{
    error::VMCoreError,
    program::{loader::ProgramLoader, types::program_state::ProgramState},
    state::memory::Memory,
};
use fr_pvm_types::common::RegValue;
use std::sync::Arc;

/// Compiled program module of the refine context (`c`), created by `compile` and instantiated by `machine`.
#[derive(Clone)]
pub(crate) struct ProgramModule {
    /// Program of the module, decoded once with its basic block gas costs and shared with its inner PVM instances
    pub(crate) program_state: Arc<ProgramState>,
}

impl ProgramModule {
    /// Compiles `program_code` for `compile`, which fails like `deblob(p, 0)` when the blob is invalid.
    pub(crate) fn compile(program_code: &[u8]) -> Result<Self, VMCoreError> {
        let mut program_state = ProgramState::default();
        ProgramLoader::load_program(program_code, &mut program_state)?;
        Ok(Self {
            program_state: Arc::new(program_state),
        })
    }
}

/// Inner PVM instance of the refine context (`m`), created by `machine` and run by `invoke`.
#[derive(Clone)]
pub(crate) struct InnerPVM {
    /// **`p`**: Program of the inner PVM, shared with the module it was instantiated from
    pub(crate) program_state: Arc<ProgramState>,
    /// **`u`**: RAM of the inner PVM
    pub(crate) memory: Memory,
    /// `i`: Program counter
    pub(crate) pc: RegValue,
    /// `g̃`: Gas-charged flag, kept between `invoke` calls so that resuming inside a basic block charges no gas again
    pub(crate) is_basic_block_gas_charged: bool,
    /// `h`: Handle of the module it was instantiated from, which keeps the handle in use after the module is expunged
    pub(crate) module_handle: usize,
}

impl InnerPVM {
    /// Instantiates the module under `module_handle` for `machine`, which fails like `deblob(c[h], i)` when `pc` is not an instruction.
    pub(crate) fn instantiate(
        module: &ProgramModule,
        module_handle: usize,
        pc: RegValue,
    ) -> Result<Self, VMCoreError> {
        let is_instruction =
            usize::try_from(pc).is_ok_and(|pc| module.program_state.instruction_at(pc).is_some());
        if !is_instruction {
            return Err(VMCoreError::InvalidPCVal(pc));
        }
        Ok(Self {
            program_state: module.program_state.clone(),
            memory: Memory::new_inner(),
            pc,
            is_basic_block_gas_charged: false,
            module_handle,
        })
    }
}

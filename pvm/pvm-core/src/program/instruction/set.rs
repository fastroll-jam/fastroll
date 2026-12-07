#![allow(clippy::manual_checked_ops)]

use crate::{
    continue_with_mem_write, continue_with_reg_write,
    error::VMCoreError,
    interpreter::{Interpreter, SingleStepResult},
    jump_result, jump_result_with_reg_write, mem_page_fault, mem_panic,
    program::{instruction::Instruction, types::program_state::ProgramState},
    state::{
        memory::MemoryError,
        state_change::{MemWrite, VMStateChange},
        vm_state::VMState,
    },
    utils::{SextInputSize, VMUtils},
};
use fr_pvm_types::{
    common::{MemAddress, RegValue},
    constants::JUMP_ALIGNMENT,
    exit_reason::ExitReason,
};

// Convert RegValue to smaller int types by taking the lower bits
fn reg_to_mem_address(reg: RegValue) -> MemAddress {
    reg as MemAddress
}

fn reg_to_u8(reg: RegValue) -> u8 {
    reg as u8
}

fn reg_to_u16(reg: RegValue) -> u16 {
    reg as u16
}

fn reg_to_u32(reg: RegValue) -> u32 {
    reg as u32
}

#[allow(clippy::useless_conversion)]
fn reg_to_u64(reg: RegValue) -> u64 {
    reg
}

fn reg_to_usize(reg: RegValue) -> usize {
    reg as usize
}

/// A collection of single-step PVM instruction execution functions.
pub struct InstructionSet;
impl InstructionSet {
    //
    // Group 0: Helper functions
    //

    /// Determines the next instruction counter of a conditional jump, `branch(b, C)` of the GP.
    ///
    /// Returns a PVM panic unless both the target `b` and the next instruction start basic blocks, whether or not the branch is taken.
    fn branch(
        vm_state: &VMState,
        program_state: &ProgramState,
        target: RegValue,
        condition: bool,
    ) -> (ExitReason, RegValue) {
        let next_pc = Interpreter::next_pc(vm_state.pc, program_state);
        if !Self::is_basic_block_start(program_state, target)
            || !Self::is_basic_block_start(program_state, next_pc)
        {
            return (ExitReason::Panic, vm_state.pc);
        }
        if condition {
            (ExitReason::Continue, target)
        } else {
            (ExitReason::Continue, next_pc)
        }
    }

    /// Determines the next instruction counter of an unconditional static jump, `sjump(b)` of the GP.
    ///
    /// Returns a PVM panic unless the target `b` starts a basic block.
    fn static_jump(
        vm_state: &VMState,
        program_state: &ProgramState,
        target: RegValue,
    ) -> (ExitReason, RegValue) {
        if Self::is_basic_block_start(program_state, target) {
            (ExitReason::Continue, target)
        } else {
            (ExitReason::Panic, vm_state.pc)
        }
    }

    /// Checks whether a full 64-bit jump target starts a basic block, so a target past `usize` does not.
    fn is_basic_block_start(program_state: &ProgramState, target: RegValue) -> bool {
        usize::try_from(target).is_ok_and(|target| program_state.is_basic_block_start(target))
    }

    /// Performs a dynamic jump operation.
    ///
    /// This function handles jumps where the next instruction is dynamically computed.
    /// The jump address is derived from the jump table, with special handling for memory alignment
    /// and validity checks. Specifically, the dynamic addresses are set as jump table indices
    /// incremented by one and multiplied by the `JUMP_ALIGNMENT`.
    pub fn djump(
        vm_state: &VMState,
        program_state: &ProgramState,
        a: usize,
    ) -> Result<(ExitReason, RegValue), VMCoreError> {
        const SPECIAL_HALT_VALUE: usize = (1 << 32) - (1 << 16);

        if a == SPECIAL_HALT_VALUE {
            return Ok((ExitReason::RegularHalt, vm_state.pc));
        }

        let jump_table_len = program_state.jump_table.len();

        // Check if the argument `a` is valid and compute the target
        if a == 0 || a > jump_table_len * JUMP_ALIGNMENT || !a.is_multiple_of(JUMP_ALIGNMENT) {
            return Ok((ExitReason::Panic, vm_state.pc));
        }

        let Some(aligned_index) = (a / JUMP_ALIGNMENT).checked_sub(1) else {
            return Ok((ExitReason::Panic, vm_state.pc));
        };
        let &target = program_state
            .jump_table
            .get(aligned_index)
            .ok_or(VMCoreError::JumpTableOutOfBounds(aligned_index))?;

        if program_state.is_basic_block_start(target as usize) {
            Ok((ExitReason::Continue, target as RegValue))
        } else {
            Ok((ExitReason::Panic, vm_state.pc))
        }
    }

    //
    // Group 1: Instructions without Arguments
    //

    /// `panic` with no mutation to the VM state
    ///
    /// Opcode: 0
    pub fn trap(
        vm_state: &VMState,
        _program_state: &ProgramState,
    ) -> Result<SingleStepResult, VMCoreError> {
        Ok(SingleStepResult {
            exit_reason: ExitReason::Panic,
            state_change: VMStateChange {
                new_pc: vm_state.pc,
                ..Default::default()
            },
        })
    }

    /// Jump to the next instruction, which must start a basic block
    ///
    /// Opcode: 1
    pub fn fallthrough(
        vm_state: &VMState,
        program_state: &ProgramState,
    ) -> Result<SingleStepResult, VMCoreError> {
        let next_pc = Interpreter::next_pc(vm_state.pc, program_state);
        let (exit_reason, target) = Self::static_jump(vm_state, program_state, next_pc);
        jump_result!(exit_reason, target)
    }

    /// Continue program with no mutation to the VM state
    ///
    /// Marks the code starting at this instruction as unlikely to run, so a branch into it costs less gas (`𝔟`).
    ///
    /// Opcode: 2
    pub fn unlikely(
        vm_state: &VMState,
        program_state: &ProgramState,
    ) -> Result<SingleStepResult, VMCoreError> {
        Ok(SingleStepResult {
            exit_reason: ExitReason::Continue,
            state_change: VMStateChange {
                new_pc: Interpreter::next_pc(vm_state.pc, program_state),
                ..Default::default()
            },
        })
    }

    //
    // Group 2: Instructions with Arguments of One Immediate
    //

    /// Invoke host function call
    ///
    /// Opcode: 10
    pub fn ecalli(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let exit_reason = ExitReason::HostCall(ins.imm1()?);

        Ok(SingleStepResult {
            exit_reason,
            state_change: VMStateChange {
                new_pc: Interpreter::next_pc(vm_state.pc, program_state),
                ..Default::default()
            },
        })
    }

    //
    // Group 3: Instructions with Arguments of One Register and One Extended Width Immediate
    //

    /// Load a 64-bit immediate value into a register
    ///
    /// Opcode: 20
    pub fn load_imm_64(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        continue_with_reg_write!(
            vm_state.pc,
            program_state,
            ins.rs1()?,
            reg_to_u64(ins.imm1()?)
        )
    }

    //
    // Group 4: Instructions with Arguments of Two Immediates
    //

    /// Store immediate argument value to the memory as `u8` integer type
    ///
    /// Opcode: 30
    pub fn store_imm_u8(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let imm_address = reg_to_mem_address(ins.imm1()?);
        let imm_value = ins.imm2()?;
        let value = [(imm_value & 0xFF) as u8]; // mod 2^8
        continue_with_mem_write!(vm_state.pc, program_state, imm_address, value)
    }

    /// Store immediate argument value to the memory as `u16` integer type
    ///
    /// Opcode: 31
    pub fn store_imm_u16(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let imm_address = reg_to_mem_address(ins.imm1()?);
        let imm_value = ins.imm2()?;
        let value = ((imm_value & 0xFFFF) as u16).to_le_bytes(); // mod 2^16
        continue_with_mem_write!(vm_state.pc, program_state, imm_address, value)
    }

    /// Store immediate argument value to the memory as `u32` integer type
    ///
    /// Opcode: 32
    pub fn store_imm_u32(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let imm_address = reg_to_mem_address(ins.imm1()?);
        let imm_value = ins.imm2()?;
        let value = ((imm_value & 0xFFFF_FFFF) as u32).to_le_bytes(); // mod 2^32
        continue_with_mem_write!(vm_state.pc, program_state, imm_address, value)
    }

    /// Store immediate argument value to the memory as `u64` integer type
    ///
    /// Opcode: 33
    pub fn store_imm_u64(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let imm_address = reg_to_mem_address(ins.imm1()?);
        let imm_value = ins.imm2()?;
        let value = imm_value.to_le_bytes();
        continue_with_mem_write!(vm_state.pc, program_state, imm_address, value)
    }

    //
    // Group 5: Instructions with Arguments of One Offset
    //

    /// Jump to the target address with no condition checks
    ///
    /// Opcode: 40
    pub fn jump(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let target = ins.imm1()?;
        tracing::trace!("{:?} target: {target}\n", ins.op);
        let (exit_reason, target) = Self::static_jump(vm_state, program_state, target);
        jump_result!(exit_reason, target)
    }

    //
    // Group 6: Instructions with Arguments of One Register & One Immediate
    //

    /// Jump to an address stored in a register plus an immediate offset
    ///
    /// Indirect jump instruction. It adds the value in the specified
    /// register to an immediate value offset, then jumps to the resulting address.
    ///
    /// Opcode: 50
    pub fn jump_ind(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let rs1_val = vm_state.read_rs1(ins)?;
        let imm1 = ins.imm1()?;
        let jump_address = reg_to_usize(rs1_val.wrapping_add(imm1) & 0xFFFF_FFFF);
        let (exit_reason, target) = Self::djump(vm_state, program_state, jump_address)?;
        tracing::trace!("{:?} target: {target}\n", ins.op);
        jump_result!(exit_reason, target)
    }

    /// Load an immediate value into a register
    ///
    /// Opcode: 51
    pub fn load_imm(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, ins.imm1()?)
    }

    /// Load an unsigned 8-bit value from memory into a register
    ///
    /// Opcode: 52
    pub fn load_u8(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let imm_address = reg_to_mem_address(ins.imm1()?);
        match vm_state.memory.read_byte(imm_address) {
            Ok(val) => {
                continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, val as RegValue)
            }
            Err(MemoryError::Forbidden(_)) => mem_panic!(),
            Err(MemoryError::AccessViolation(addr)) => mem_page_fault!(addr),
            Err(e) => Err(e.into()),
        }
    }

    /// Load a signed 8-bit value from memory into register
    ///
    /// Opcode: 53
    pub fn load_i8(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let imm_address = reg_to_mem_address(ins.imm1()?);
        match vm_state.memory.read_byte(imm_address) {
            Ok(val) => {
                let val_extended = VMUtils::sext(val, SextInputSize::Octets1);
                continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, val_extended)
            }
            Err(MemoryError::Forbidden(_)) => mem_panic!(),
            Err(MemoryError::AccessViolation(addr)) => mem_page_fault!(addr),
            Err(e) => Err(e.into()),
        }
    }

    /// Load unsigned 16-bit value from memory into register
    ///
    /// Opcode: 54
    pub fn load_u16(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let imm_address = reg_to_mem_address(ins.imm1()?);
        match vm_state.memory.read_bytes_fixed::<2>(imm_address) {
            Ok(val) => {
                let val_decoded = u16::from_le_bytes(val);
                continue_with_reg_write!(
                    vm_state.pc,
                    program_state,
                    ins.rs1()?,
                    val_decoded as RegValue
                )
            }
            Err(MemoryError::Forbidden(_)) => mem_panic!(),
            Err(MemoryError::AccessViolation(addr)) => mem_page_fault!(addr),
            Err(e) => Err(e.into()),
        }
    }

    /// Load signed 16-bit value from memory into register
    ///
    /// Opcode: 55
    pub fn load_i16(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let imm_address = reg_to_mem_address(ins.imm1()?);
        match vm_state.memory.read_bytes_fixed::<2>(imm_address) {
            Ok(val) => {
                let val_decoded = u16::from_le_bytes(val);
                let val_extended = VMUtils::sext(val_decoded, SextInputSize::Octets2);
                continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, val_extended)
            }
            Err(MemoryError::Forbidden(_)) => mem_panic!(),
            Err(MemoryError::AccessViolation(addr)) => mem_page_fault!(addr),
            Err(e) => Err(e.into()),
        }
    }

    /// Load unsigned 32-bit value from memory into register
    ///
    /// Opcode: 56
    pub fn load_u32(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let imm_address = reg_to_mem_address(ins.imm1()?);
        match vm_state.memory.read_bytes_fixed::<4>(imm_address) {
            Ok(val) => {
                let val_decoded = u32::from_le_bytes(val);
                continue_with_reg_write!(
                    vm_state.pc,
                    program_state,
                    ins.rs1()?,
                    val_decoded as RegValue
                )
            }
            Err(MemoryError::Forbidden(_)) => mem_panic!(),
            Err(MemoryError::AccessViolation(addr)) => mem_page_fault!(addr),
            Err(e) => Err(e.into()),
        }
    }

    /// Load signed 32-bit value from memory into register
    ///
    /// Opcode: 57
    pub fn load_i32(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let imm_address = reg_to_mem_address(ins.imm1()?);
        match vm_state.memory.read_bytes_fixed::<4>(imm_address) {
            Ok(val) => {
                let val_decoded = u32::from_le_bytes(val);
                let val_extended = VMUtils::sext(val_decoded, SextInputSize::Octets4);
                continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, val_extended)
            }
            Err(MemoryError::Forbidden(_)) => mem_panic!(),
            Err(MemoryError::AccessViolation(addr)) => mem_page_fault!(addr),
            Err(e) => Err(e.into()),
        }
    }

    /// Load unsigned 64-bit value from memory into register
    ///
    /// Opcode: 58
    pub fn load_u64(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let imm_address = reg_to_mem_address(ins.imm1()?);
        match vm_state.memory.read_bytes_fixed::<8>(imm_address) {
            Ok(val) => {
                let val_decoded = u64::from_le_bytes(val);
                continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, val_decoded)
            }
            Err(MemoryError::Forbidden(_)) => mem_panic!(),
            Err(MemoryError::AccessViolation(addr)) => mem_page_fault!(addr),
            Err(e) => Err(e.into()),
        }
    }

    /// Store register value to the memory as 8-bit unsigned integer
    ///
    /// Opcode: 59
    pub fn store_u8(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let imm_address = reg_to_mem_address(ins.imm1()?);
        let rs1_val = reg_to_u8(vm_state.read_rs1(ins)? & 0xFF);
        continue_with_mem_write!(vm_state.pc, program_state, imm_address, [rs1_val])
    }

    /// Store register value to memory as 16-bit unsigned integer
    ///
    /// Opcode: 60
    pub fn store_u16(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let imm_address = reg_to_mem_address(ins.imm1()?);
        let rs1_val = reg_to_u16(vm_state.read_rs1(ins)? & 0xFFFF);
        continue_with_mem_write!(
            vm_state.pc,
            program_state,
            imm_address,
            rs1_val.to_le_bytes()
        )
    }

    /// Store register value to memory as 32-bit unsigned integer
    ///
    /// Opcode: 61
    pub fn store_u32(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let imm_address = reg_to_mem_address(ins.imm1()?);
        let rs1_val = reg_to_u32(vm_state.read_rs1(ins)? & 0xFFFF_FFFF);
        continue_with_mem_write!(
            vm_state.pc,
            program_state,
            imm_address,
            rs1_val.to_le_bytes()
        )
    }

    /// Store register value to memory as 64-bit unsigned integer
    ///
    /// Opcode: 62
    pub fn store_u64(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let imm_address = reg_to_mem_address(ins.imm1()?);
        let rs1_val = reg_to_u64(vm_state.read_rs1(ins)?);
        continue_with_mem_write!(
            vm_state.pc,
            program_state,
            imm_address,
            rs1_val.to_le_bytes()
        )
    }

    //
    // Group 7: Instructions with Arguments of One Register & Two Immediates
    //

    /// Store immediate 8-bit value to memory indirectly
    ///
    /// Opcode: 70
    pub fn store_imm_ind_u8(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let address = reg_to_mem_address(vm_state.read_rs1(ins)?.wrapping_add(ins.imm1()?));
        let value = [reg_to_u8(ins.imm2()? & 0xFF)];
        continue_with_mem_write!(vm_state.pc, program_state, address, value)
    }

    /// Store immediate 16-bit value to memory indirectly
    ///
    /// Opcode: 71
    pub fn store_imm_ind_u16(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let address = reg_to_mem_address(vm_state.read_rs1(ins)?.wrapping_add(ins.imm1()?));
        let value = reg_to_u16(ins.imm2()? & 0xFFFF).to_le_bytes();
        continue_with_mem_write!(vm_state.pc, program_state, address, value)
    }

    /// Store immediate 32-bit value to memory indirectly
    ///
    /// Opcode: 72
    pub fn store_imm_ind_u32(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let address = reg_to_mem_address(vm_state.read_rs1(ins)?.wrapping_add(ins.imm1()?));
        let value = reg_to_u32(ins.imm2()? & 0xFFFF_FFFF).to_le_bytes();
        continue_with_mem_write!(vm_state.pc, program_state, address, value)
    }

    /// Store immediate 64-bit value to memory indirectly
    ///
    /// Opcode: 73
    pub fn store_imm_ind_u64(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let address = reg_to_mem_address(vm_state.read_rs1(ins)?.wrapping_add(ins.imm1()?));
        let value = reg_to_u64(ins.imm2()?).to_le_bytes();
        continue_with_mem_write!(vm_state.pc, program_state, address, value)
    }

    //
    // Group 8: Instructions with Arguments of One Register, One Immediate and One Offset
    //

    /// Load immediate value and jump to the offset address
    ///
    /// Opcode: 80
    pub fn load_imm_jump(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let target = ins.imm2()?;
        tracing::trace!("{:?} target: {target}\n", ins.op);
        let (exit_reason, target) = Self::static_jump(vm_state, program_state, target);
        jump_result_with_reg_write!(exit_reason, target, ins.rs1()?, ins.imm1()?)
    }

    /// Branch if equal to immediate
    ///
    /// Opcode: 81
    pub fn branch_eq_imm(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let target = ins.imm2()?;
        let condition = vm_state.read_rs1(ins)? == ins.imm1()?;
        let (exit_reason, target) = Self::branch(vm_state, program_state, target, condition);
        tracing::trace!("{:?} target: {target}\n", ins.op);
        jump_result!(exit_reason, target)
    }

    /// Branch if not equal to immediate
    ///
    /// Opcode: 82
    pub fn branch_ne_imm(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let target = ins.imm2()?;
        let condition = vm_state.read_rs1(ins)? != ins.imm1()?;
        let (exit_reason, target) = Self::branch(vm_state, program_state, target, condition);
        tracing::trace!("{:?} target: {target}\n", ins.op);
        jump_result!(exit_reason, target)
    }

    /// Branch if less than immediate (unsigned)
    ///
    /// Opcode: 83
    pub fn branch_lt_u_imm(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let target = ins.imm2()?;
        let condition = vm_state.read_rs1(ins)? < ins.imm1()?;
        let (exit_reason, target) = Self::branch(vm_state, program_state, target, condition);
        tracing::trace!("{:?} target: {target}\n", ins.op);
        jump_result!(exit_reason, target)
    }

    /// Branch if less than or equal to immediate (unsigned)
    ///
    /// Opcode: 84
    pub fn branch_le_u_imm(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let target = ins.imm2()?;
        let condition = vm_state.read_rs1(ins)? <= ins.imm1()?;
        let (exit_reason, target) = Self::branch(vm_state, program_state, target, condition);
        tracing::trace!("{:?} target: {target}\n", ins.op);
        jump_result!(exit_reason, target)
    }

    /// Branch if greater than or equal to immediate (unsigned)
    ///
    /// Opcode: 85
    pub fn branch_ge_u_imm(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let target = ins.imm2()?;
        let condition = vm_state.read_rs1(ins)? >= ins.imm1()?;
        let (exit_reason, target) = Self::branch(vm_state, program_state, target, condition);
        tracing::trace!("{:?} target: {target}\n", ins.op);
        jump_result!(exit_reason, target)
    }

    /// Branch if greater than immediate (unsigned)
    ///
    /// Opcode: 86
    pub fn branch_gt_u_imm(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let target = ins.imm2()?;
        let condition = vm_state.read_rs1(ins)? > ins.imm1()?;
        let (exit_reason, target) = Self::branch(vm_state, program_state, target, condition);
        tracing::trace!("{:?} target: {target}\n", ins.op);
        jump_result!(exit_reason, target)
    }

    /// Branch if less than immediate (signed)
    ///
    /// Opcode: 87
    pub fn branch_lt_s_imm(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let target = ins.imm2()?;
        let rs1_val = VMUtils::u64_to_i64(vm_state.read_rs1(ins)?);
        let imm_val = VMUtils::u64_to_i64(ins.imm1()?);
        let condition = rs1_val < imm_val;
        let (exit_reason, target) = Self::branch(vm_state, program_state, target, condition);
        tracing::trace!("{:?} target: {target}\n", ins.op);
        jump_result!(exit_reason, target)
    }

    /// Branch if less than or equal to immediate (signed)
    ///
    /// Opcode: 88
    pub fn branch_le_s_imm(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let target = ins.imm2()?;
        let rs1_val = VMUtils::u64_to_i64(vm_state.read_rs1(ins)?);
        let imm_val = VMUtils::u64_to_i64(ins.imm1()?);
        let condition = rs1_val <= imm_val;
        let (exit_reason, target) = Self::branch(vm_state, program_state, target, condition);
        tracing::trace!("{:?} target: {target}\n", ins.op);
        jump_result!(exit_reason, target)
    }

    /// Branch if greater than or equal to immediate (signed)
    ///
    /// Opcode: 89
    pub fn branch_ge_s_imm(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let target = ins.imm2()?;
        let rs1_val = VMUtils::u64_to_i64(vm_state.read_rs1(ins)?);
        let imm_val = VMUtils::u64_to_i64(ins.imm1()?);
        let condition = rs1_val >= imm_val;
        let (exit_reason, target) = Self::branch(vm_state, program_state, target, condition);
        tracing::trace!("{:?} target: {target}\n", ins.op);
        jump_result!(exit_reason, target)
    }

    /// Branch if greater than immediate (signed)
    ///
    /// Opcode: 90
    pub fn branch_gt_s_imm(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let target = ins.imm2()?;
        let rs1_val = VMUtils::u64_to_i64(vm_state.read_rs1(ins)?);
        let imm_val = VMUtils::u64_to_i64(ins.imm1()?);
        let condition = rs1_val > imm_val;
        let (exit_reason, target) = Self::branch(vm_state, program_state, target, condition);
        tracing::trace!("{:?} target: {target}\n", ins.op);
        jump_result!(exit_reason, target)
    }

    //
    // Group 9: Instructions with Arguments of Two Registers
    //

    /// Move value from one register to another
    ///
    /// Opcode: 100
    pub fn move_reg(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let rs1_val = vm_state.read_rs1(ins)?;
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, rs1_val)
    }

    /// Count the number of set bits of a 64-bit value
    ///
    /// Opcode: 101
    pub fn count_set_bits_64(
        vm_state: &mut VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let rs1_val = vm_state.read_rs1(ins)?;
        let set_bits = VMUtils::u64_to_bits(rs1_val).count_ones() as u64;
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, set_bits)
    }

    /// Count the number of set bits of a 64-bit value
    ///
    /// Opcode: 102
    pub fn count_set_bits_32(
        vm_state: &mut VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let rs1_val = reg_to_u32(vm_state.read_rs1(ins)? & 0xFFFF_FFFF);
        let set_bits = VMUtils::u32_to_bits(rs1_val).count_ones() as u64;
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, set_bits)
    }

    /// Count the number of leading zeroes of a 64-bit value
    ///
    /// Opcode: 103
    pub fn leading_zero_bits_64(
        vm_state: &mut VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let rs1_val = vm_state.read_rs1(ins)?;
        let leading_zeros = rs1_val.leading_zeros() as u64;
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, leading_zeros)
    }

    /// Count the number of leading zeroes of a 32-bit value
    ///
    /// Opcode: 104
    pub fn leading_zero_bits_32(
        vm_state: &mut VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let rs1_val = reg_to_u32(vm_state.read_rs1(ins)? & 0xFFFF_FFFF);
        let leading_zeros = rs1_val.leading_zeros() as u64;
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, leading_zeros)
    }

    /// Count the number of trailing zeroes of a 64-bit value
    ///
    /// Opcode: 105
    pub fn trailing_zero_bits_64(
        vm_state: &mut VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let rs1_val = vm_state.read_rs1(ins)?;
        let trailing_zeros = rs1_val.trailing_zeros() as u64;
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, trailing_zeros)
    }

    /// Count the number of trailing zeroes of a 32-bit value
    ///
    /// Opcode: 106
    pub fn trailing_zero_bits_32(
        vm_state: &mut VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let rs1_val = reg_to_u32(vm_state.read_rs1(ins)? & 0xFFFF_FFFF);
        let trailing_zeros = rs1_val.trailing_zeros() as u64;
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, trailing_zeros)
    }

    /// Sign extend a 8-bit value
    ///
    /// Opcode: 107
    pub fn sign_extend_8(
        vm_state: &mut VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let rs1_val = reg_to_u8(vm_state.read_rs1(ins)? & 0xFF);
        let val = VMUtils::i64_to_u64(VMUtils::u8_to_i8(rs1_val) as i64);
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, val)
    }

    /// Sign extend a 16-bit value
    ///
    /// Opcode: 108
    pub fn sign_extend_16(
        vm_state: &mut VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let rs1_val = reg_to_u16(vm_state.read_rs1(ins)? & 0xFFFF);
        let val = VMUtils::i64_to_u64(VMUtils::u16_to_i16(rs1_val) as i64);
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, val)
    }

    /// Zero extend a 16-bit value
    ///
    /// Opcode: 109
    pub fn zero_extend_16(
        vm_state: &mut VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let rs1_val = vm_state.read_rs1(ins)? & 0xFFFF;
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, rs1_val)
    }

    /// Reverse bytes of a 64-bit value
    ///
    /// Opcode: 110
    pub fn reverse_bytes(
        vm_state: &mut VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let rs1_val = vm_state.read_rs1(ins)?;
        let rev_val = rs1_val.swap_bytes();
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, rev_val)
    }

    //
    // Group 10: Instructions with Arguments of Two Registers & One Immediate
    //

    /// Store 8-bit value to memory indirectly
    ///
    /// Opcode: 120
    pub fn store_ind_u8(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let address = reg_to_mem_address(vm_state.read_rs2(ins)?.wrapping_add(ins.imm1()?));
        let value = [reg_to_u8(vm_state.read_rs1(ins)? & 0xFF)];
        continue_with_mem_write!(vm_state.pc, program_state, address, value)
    }

    /// Store 16-bit value to memory indirectly
    ///
    /// Opcode: 121
    pub fn store_ind_u16(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let address = reg_to_mem_address(vm_state.read_rs2(ins)?.wrapping_add(ins.imm1()?));
        let value = reg_to_u16(vm_state.read_rs1(ins)? & 0xFFFF).to_le_bytes();
        continue_with_mem_write!(vm_state.pc, program_state, address, value)
    }

    /// Store 32-bit value to memory indirectly
    ///
    /// Opcode: 122
    pub fn store_ind_u32(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let address = reg_to_mem_address(vm_state.read_rs2(ins)?.wrapping_add(ins.imm1()?));
        let value = reg_to_u32(vm_state.read_rs1(ins)? & 0xFFFF_FFFF).to_le_bytes();
        continue_with_mem_write!(vm_state.pc, program_state, address, value)
    }

    /// Store 64-bit value to memory indirectly
    ///
    /// Opcode: 123
    pub fn store_ind_u64(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let address = reg_to_mem_address(vm_state.read_rs2(ins)?.wrapping_add(ins.imm1()?));
        let value = reg_to_u64(vm_state.read_rs1(ins)?).to_le_bytes();
        continue_with_mem_write!(vm_state.pc, program_state, address, value)
    }

    /// Load 8-bit unsigned value from memory indirectly
    ///
    /// Opcode: 124
    pub fn load_ind_u8(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let address = reg_to_mem_address(vm_state.read_rs2(ins)?.wrapping_add(ins.imm1()?));
        match vm_state.memory.read_byte(address) {
            Ok(val) => {
                continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, val as RegValue)
            }
            Err(MemoryError::Forbidden(_)) => mem_panic!(),
            Err(MemoryError::AccessViolation(addr)) => mem_page_fault!(addr),
            Err(e) => Err(e.into()),
        }
    }

    /// Load 8-bit signed value from memory indirectly
    ///
    /// Opcode: 125
    pub fn load_ind_i8(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let address = reg_to_mem_address(vm_state.read_rs2(ins)?.wrapping_add(ins.imm1()?));
        match vm_state.memory.read_byte(address) {
            Ok(val) => {
                let signed_val = VMUtils::u8_to_i8(val);
                let unsigned_val = VMUtils::i64_to_u64(signed_val as i64);
                continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, unsigned_val)
            }
            Err(MemoryError::Forbidden(_)) => mem_panic!(),
            Err(MemoryError::AccessViolation(addr)) => mem_page_fault!(addr),
            Err(e) => Err(e.into()),
        }
    }

    /// Load 16-bit unsigned value from memory indirectly
    ///
    /// Opcode: 126
    pub fn load_ind_u16(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let address = reg_to_mem_address(vm_state.read_rs2(ins)?.wrapping_add(ins.imm1()?));
        match vm_state.memory.read_bytes_fixed::<2>(address) {
            Ok(val) => {
                let val_decoded = u16::from_le_bytes(val);
                continue_with_reg_write!(
                    vm_state.pc,
                    program_state,
                    ins.rs1()?,
                    val_decoded as RegValue
                )
            }
            Err(MemoryError::Forbidden(_)) => mem_panic!(),
            Err(MemoryError::AccessViolation(addr)) => mem_page_fault!(addr),
            Err(e) => Err(e.into()),
        }
    }

    /// Load 16-bit signed value from memory indirectly
    ///
    /// Opcode: 127
    pub fn load_ind_i16(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let address = reg_to_mem_address(vm_state.read_rs2(ins)?.wrapping_add(ins.imm1()?));
        match vm_state.memory.read_bytes_fixed::<2>(address) {
            Ok(val) => {
                let val_decoded = u16::from_le_bytes(val);
                let signed_val = VMUtils::u16_to_i16(val_decoded);
                let unsigned_val = VMUtils::i64_to_u64(signed_val as i64);
                continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, unsigned_val)
            }
            Err(MemoryError::Forbidden(_)) => mem_panic!(),
            Err(MemoryError::AccessViolation(addr)) => mem_page_fault!(addr),
            Err(e) => Err(e.into()),
        }
    }

    /// Load 32-bit unsigned value from memory indirectly
    ///
    /// Opcode: 128
    pub fn load_ind_u32(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let address = reg_to_mem_address(vm_state.read_rs2(ins)?.wrapping_add(ins.imm1()?));
        match vm_state.memory.read_bytes_fixed::<4>(address) {
            Ok(val) => {
                let val_decoded = u32::from_le_bytes(val);
                continue_with_reg_write!(
                    vm_state.pc,
                    program_state,
                    ins.rs1()?,
                    val_decoded as RegValue
                )
            }
            Err(MemoryError::Forbidden(_)) => mem_panic!(),
            Err(MemoryError::AccessViolation(addr)) => mem_page_fault!(addr),
            Err(e) => Err(e.into()),
        }
    }

    /// Load 32-bit signed value from memory indirectly
    ///
    /// Opcode: 129
    pub fn load_ind_i32(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let address = reg_to_mem_address(vm_state.read_rs2(ins)?.wrapping_add(ins.imm1()?));
        match vm_state.memory.read_bytes_fixed::<4>(address) {
            Ok(val) => {
                let val_decoded = u32::from_le_bytes(val);
                let signed_val = VMUtils::u32_to_i32(val_decoded);
                let unsigned_val = VMUtils::i64_to_u64(signed_val as i64);
                continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, unsigned_val)
            }
            Err(MemoryError::Forbidden(_)) => mem_panic!(),
            Err(MemoryError::AccessViolation(addr)) => mem_page_fault!(addr),
            Err(e) => Err(e.into()),
        }
    }

    /// Load 64-bit unsigned value from memory indirectly
    ///
    /// Opcode: 130
    pub fn load_ind_u64(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let address = reg_to_mem_address(vm_state.read_rs2(ins)?.wrapping_add(ins.imm1()?));
        match vm_state.memory.read_bytes_fixed::<8>(address) {
            Ok(val) => {
                let val_decoded = u64::from_le_bytes(val);
                continue_with_reg_write!(
                    vm_state.pc,
                    program_state,
                    ins.rs1()?,
                    val_decoded as RegValue
                )
            }
            Err(MemoryError::Forbidden(_)) => mem_panic!(),
            Err(MemoryError::AccessViolation(addr)) => mem_page_fault!(addr),
            Err(e) => Err(e.into()),
        }
    }

    /// Add 32-bit immediate to register value and allocate to another register
    ///
    /// Opcode: 131
    pub fn add_imm_32(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let result = vm_state.read_rs2(ins)?.wrapping_add(ins.imm1()?);
        let result_extended = VMUtils::sext(result & 0xFFFF_FFFF, SextInputSize::Octets4);
        continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, result_extended)
    }

    /// Bitwise AND with immediate
    ///
    /// Opcode: 132
    pub fn and_imm(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let result = vm_state.read_rs2(ins)? & ins.imm1()?;
        continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, result)
    }

    /// Bitwise XOR with immediate
    ///
    /// Opcode: 133
    pub fn xor_imm(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let result = vm_state.read_rs2(ins)? ^ ins.imm1()?;
        continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, result)
    }

    /// Bitwise OR with immediate
    ///
    /// Opcode: 134
    pub fn or_imm(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let result = vm_state.read_rs2(ins)? | ins.imm1()?;
        continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, result)
    }

    /// Multiply with 32-bit immediate
    ///
    /// Opcode: 135
    pub fn mul_imm_32(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let result = vm_state.read_rs2(ins)?.wrapping_mul(ins.imm1()?);
        let result_extended = VMUtils::sext(result & 0xFFFF_FFFF, SextInputSize::Octets4);
        continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, result_extended)
    }

    /// Set if less than immediate (unsigned)
    ///
    /// Opcode: 136
    pub fn set_lt_u_imm(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let rs2_val = vm_state.read_rs2(ins)?;
        let imm1_val = ins.imm1()?;
        let result = if rs2_val < imm1_val { 1 } else { 0 };
        continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, result)
    }

    /// Set if less than immediate (signed)
    ///
    /// Opcode: 137
    pub fn set_lt_s_imm(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let rs2_val_s = VMUtils::u64_to_i64(vm_state.read_rs2(ins)?);
        let imm1_val_s = VMUtils::u64_to_i64(ins.imm1()?);
        let result = if rs2_val_s < imm1_val_s { 1 } else { 0 };
        continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, result)
    }

    /// Shift left logical with 32-bit immediate
    ///
    /// Opcode: 138
    pub fn shlo_l_imm_32(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let shift = ins.imm1()? & 0x1F; // mod 32
        let result = vm_state.read_rs2(ins)? << shift;
        let result_extended = VMUtils::sext(result & 0xFFFF_FFFF, SextInputSize::Octets4);
        continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, result_extended)
    }

    /// Shift right logical with 32-bit immediate
    ///
    /// Opcode: 139
    pub fn shlo_r_imm_32(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let shift = ins.imm1()? & 0x1F; // mod 32
        let rs2_val = vm_state.read_rs2(ins)?;
        let result = (rs2_val & 0xFFFF_FFFF) >> shift;
        let result_extended = VMUtils::sext(result, SextInputSize::Octets4);
        continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, result_extended)
    }

    /// Shift right arithmetic with 32-bit immediate
    ///
    /// Opcode: 140
    pub fn shar_r_imm_32(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let shift = ins.imm1()? & 0x1F; // mod 32
        let rs2_val = vm_state.read_rs2(ins)?;
        let rs2_val_s = VMUtils::u32_to_i32((rs2_val & 0xFFFF_FFFF) as u32);
        let result = rs2_val_s >> shift;
        let result_u = VMUtils::i64_to_u64(result as i64);
        continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, result_u)
    }

    /// Negate and add 32-bit immediate
    ///
    /// Opcode: 141
    pub fn neg_add_imm_32(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let result = ins
            .imm1()?
            .wrapping_add(1 << 32)
            .wrapping_sub(vm_state.read_rs2(ins)?);
        let result_extended = VMUtils::sext(result & 0xFFFF_FFFF, SextInputSize::Octets4);
        continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, result_extended)
    }

    /// Set if greater than immediate (unsigned)
    ///
    /// Opcode: 142
    pub fn set_gt_u_imm(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let rs2_val = vm_state.read_rs2(ins)?;
        let imm1_val = ins.imm1()?;
        let result = if rs2_val > imm1_val { 1 } else { 0 };
        continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, result)
    }

    /// Set if greater than immediate (signed)
    ///
    /// Opcode: 143
    pub fn set_gt_s_imm(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let rs2_val_s = VMUtils::u64_to_i64(vm_state.read_rs2(ins)?);
        let imm1_val_s = VMUtils::u64_to_i64(ins.imm1()?);
        let result = if rs2_val_s > imm1_val_s { 1 } else { 0 };
        continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, result)
    }

    /// Shift left logical with 32-bit immediate (alternative)
    ///
    /// Opcode: 144
    pub fn shlo_l_imm_alt_32(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let shift = vm_state.read_rs2(ins)? & 0x1F; // mod 32
        let result = ins.imm1()? << shift;
        let result_extended = VMUtils::sext(result & 0xFFFF_FFFF, SextInputSize::Octets4);
        continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, result_extended)
    }

    /// Shift right logical with 32-bit immediate (alternative)
    ///
    /// Opcode: 145
    pub fn shlo_r_imm_alt_32(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let shift = vm_state.read_rs2(ins)? & 0x1F; // mod 32
        let imm1 = ins.imm1()?;
        let result = (imm1 & 0xFFFF_FFFF) >> shift;
        let result_extended = VMUtils::sext(result, SextInputSize::Octets4);
        continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, result_extended)
    }

    /// Shift right arithmetic with 32-bit immediate (alternative)
    ///
    /// Opcode: 146
    pub fn shar_r_imm_alt_32(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let shift = vm_state.read_rs2(ins)? & 0x1F; // mod 32
        let imm1 = ins.imm1()?;
        let imm1_val_s = VMUtils::u32_to_i32((imm1 & 0xFFFF_FFFF) as u32);
        let result = imm1_val_s >> shift;
        let result_u = VMUtils::i64_to_u64(result as i64);
        continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, result_u)
    }

    /// Conditional move if zero with immediate
    ///
    /// Opcode: 147
    pub fn cmov_iz_imm(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let result = if vm_state.read_rs2(ins)? == 0 {
            ins.imm1()?
        } else {
            vm_state.read_rs1(ins)?
        };
        continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, result)
    }

    /// Conditional move if not zero with immediate
    ///
    /// Opcode: 148
    pub fn cmov_nz_imm(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let result = if vm_state.read_rs2(ins)? != 0 {
            ins.imm1()?
        } else {
            vm_state.read_rs1(ins)?
        };
        continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, result)
    }

    /// Add 64-bit immediate to register value and allocate to another register
    ///
    /// Opcode: 149
    pub fn add_imm_64(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let result = vm_state.read_rs2(ins)?.wrapping_add(ins.imm1()?);
        continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, result)
    }

    /// Multiply with 64-bit immediate
    ///
    /// Opcode: 150
    pub fn mul_imm_64(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let result = vm_state.read_rs2(ins)?.wrapping_mul(ins.imm1()?);
        continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, result)
    }

    /// Shift left logical with 64-bit immediate
    ///
    /// Opcode: 151
    pub fn shlo_l_imm_64(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let shift = ins.imm1()? & 0x3F; // mod 64
        let result = vm_state.read_rs2(ins)? << shift;
        let result_extended = VMUtils::sext(result, SextInputSize::Octets8);
        continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, result_extended)
    }

    /// Shift right logical with 64-bit immediate
    ///
    /// Opcode: 152
    pub fn shlo_r_imm_64(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let shift = ins.imm1()? & 0x3F; // mod 64
        let rs2_val = vm_state.read_rs2(ins)?;
        let result = rs2_val >> shift;
        let result_extended = VMUtils::sext(result, SextInputSize::Octets8);
        continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, result_extended)
    }

    /// Shift right arithmetic with 64-bit immediate
    ///
    /// Opcode: 153
    pub fn shar_r_imm_64(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let shift = ins.imm1()? & 0x3F; // mod 64
        let rs2_val = vm_state.read_rs2(ins)?;
        let rs2_val_s = VMUtils::u64_to_i64(rs2_val);
        let result = rs2_val_s >> shift;
        let result_u = VMUtils::i64_to_u64(result);
        continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, result_u)
    }

    /// Negate and add 64-bit immediate
    ///
    /// Opcode: 154
    pub fn neg_add_imm_64(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let result = ins.imm1()?.wrapping_sub(vm_state.read_rs2(ins)?);
        continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, result)
    }

    /// Shift left logical with 64-bit immediate (alternative)
    ///
    /// Opcode: 155
    pub fn shlo_l_imm_alt_64(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let shift = vm_state.read_rs2(ins)? & 0x3F; // mod 64
        let result = ins.imm1()? << shift;
        continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, result)
    }

    /// Shift right logical with 64-bit immediate (alternative)
    ///
    /// Opcode: 156
    pub fn shlo_r_imm_alt_64(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let shift = vm_state.read_rs2(ins)? & 0x3F; // mod 64
        let imm1 = ins.imm1()?;
        let result = imm1 >> shift;
        continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, result)
    }

    /// Shift right arithmetic with 64-bit immediate (alternative)
    ///
    /// Opcode: 157
    pub fn shar_r_imm_alt_64(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let shift = vm_state.read_rs2(ins)? & 0x3F; // mod 64
        let imm1_val_s = VMUtils::u64_to_i64(ins.imm1()?);
        let result = imm1_val_s >> shift;
        let result_u = VMUtils::i64_to_u64(result);
        continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, result_u)
    }

    /// Rotate right logical a 64-bit value by an immediate amount
    ///
    /// Opcode: 158
    pub fn rot_r_64_imm(
        vm_state: &mut VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let rotate = reg_to_u32(ins.imm1()?);
        let result = vm_state.read_rs2(ins)?.rotate_right(rotate);
        continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, result)
    }

    /// Rotate right logical a 64-bit value by an immediate amount (alternative)
    ///
    /// Opcode: 159
    pub fn rot_r_64_imm_alt(
        vm_state: &mut VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let rotate = reg_to_u32(vm_state.read_rs2(ins)?);
        let result = ins.imm1()?.rotate_right(rotate);
        continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, result)
    }

    /// Rotate right logical a 32-bit value by an immediate amount
    ///
    /// Opcode: 160
    pub fn rot_r_32_imm(
        vm_state: &mut VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let rotate = reg_to_u32(ins.imm1()?);
        let result = VMUtils::sext(
            reg_to_u32(vm_state.read_rs2(ins)?).rotate_right(rotate),
            SextInputSize::Octets4,
        );
        continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, result)
    }

    /// Rotate right logical a 32-bit value by an immediate amount (alternative)
    ///
    /// Opcode: 161
    pub fn rot_r_32_imm_alt(
        vm_state: &mut VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let rotate = reg_to_u32(vm_state.read_rs2(ins)?);
        let result = VMUtils::sext(
            reg_to_u32(ins.imm1()?).rotate_right(rotate),
            SextInputSize::Octets4,
        );
        continue_with_reg_write!(vm_state.pc, program_state, ins.rs1()?, result)
    }

    //
    // Group 11: Instructions with Arguments of Two Registers & One Offset
    //

    /// Branch if equal
    ///
    /// Opcode: 170
    pub fn branch_eq(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let target = ins.imm1()?;
        let rs1_val = vm_state.read_rs1(ins)?;
        let rs2_val = vm_state.read_rs2(ins)?;
        let condition = rs1_val == rs2_val;
        let (exit_reason, target) = Self::branch(vm_state, program_state, target, condition);
        tracing::trace!("{:?} target: {target}\n", ins.op);
        jump_result!(exit_reason, target)
    }

    /// Branch if not equal
    ///
    /// Opcode: 171
    pub fn branch_ne(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let target = ins.imm1()?;
        let rs1_val = vm_state.read_rs1(ins)?;
        let rs2_val = vm_state.read_rs2(ins)?;
        let condition = rs1_val != rs2_val;
        let (exit_reason, target) = Self::branch(vm_state, program_state, target, condition);
        tracing::trace!("{:?} target: {target}\n", ins.op);
        jump_result!(exit_reason, target)
    }

    /// Branch if less than (unsigned)
    ///
    /// Opcode: 172
    pub fn branch_lt_u(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let target = ins.imm1()?;
        let rs1_val = vm_state.read_rs1(ins)?;
        let rs2_val = vm_state.read_rs2(ins)?;
        let condition = rs1_val < rs2_val;
        let (exit_reason, target) = Self::branch(vm_state, program_state, target, condition);
        tracing::trace!("{:?} target: {target}\n", ins.op);
        jump_result!(exit_reason, target)
    }

    /// Branch if less than (signed)
    ///
    /// Opcode: 173
    pub fn branch_lt_s(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let target = ins.imm1()?;
        let rs1_val_s = VMUtils::u64_to_i64(vm_state.read_rs1(ins)?);
        let rs2_val_s = VMUtils::u64_to_i64(vm_state.read_rs2(ins)?);
        let condition = rs1_val_s < rs2_val_s;
        let (exit_reason, target) = Self::branch(vm_state, program_state, target, condition);
        tracing::trace!("{:?} target: {target}\n", ins.op);
        jump_result!(exit_reason, target)
    }

    /// Branch if greater than or equal (unsigned)
    ///
    /// Opcode: 174
    pub fn branch_ge_u(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let target = ins.imm1()?;
        let rs1_val = vm_state.read_rs1(ins)?;
        let rs2_val = vm_state.read_rs2(ins)?;
        let condition = rs1_val >= rs2_val;
        let (exit_reason, target) = Self::branch(vm_state, program_state, target, condition);
        tracing::trace!("{:?} target: {target}\n", ins.op);
        jump_result!(exit_reason, target)
    }

    /// Branch if greater than or equal (signed)
    ///
    /// Opcode: 175
    pub fn branch_ge_s(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let target = ins.imm1()?;
        let rs1_val_s = VMUtils::u64_to_i64(vm_state.read_rs1(ins)?);
        let rs2_val_s = VMUtils::u64_to_i64(vm_state.read_rs2(ins)?);
        let condition = rs1_val_s >= rs2_val_s;
        let (exit_reason, target) = Self::branch(vm_state, program_state, target, condition);
        tracing::trace!("{:?} target: {target}\n", ins.op);
        jump_result!(exit_reason, target)
    }

    //
    // Group 12: Instructions with Arguments of Two Registers & Two Immediates
    //

    /// Load immediate and jump indirect
    ///
    /// Opcode: 180
    pub fn load_imm_jump_ind(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let jump_address =
            reg_to_usize(vm_state.read_rs2(ins)?.wrapping_add(ins.imm2()?) & 0xFFFF_FFFF);
        let (exit_reason, target) = Self::djump(vm_state, program_state, jump_address)?;
        tracing::trace!("{:?} target: {target}\n", ins.op);
        jump_result_with_reg_write!(exit_reason, target, ins.rs1()?, ins.imm1()?)
    }

    //
    // Group 13: Instructions with Arguments of Three Registers
    //

    /// Add two registers and get a 32-bit value
    ///
    /// Opcode: 190
    pub fn add_32(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let result = vm_state
            .read_rs1(ins)?
            .wrapping_add(vm_state.read_rs2(ins)?);
        let result_extended = VMUtils::sext(result & 0xFFFF_FFFF, SextInputSize::Octets4);
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result_extended)
    }

    /// Subtract two registers and get a 32-bit value
    ///
    /// Opcode: 191
    pub fn sub_32(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let result = vm_state
            .read_rs1(ins)?
            .wrapping_add(1 << 32)
            .wrapping_sub(vm_state.read_rs2(ins)? & 0xFFFF_FFFF);
        let result_extended = VMUtils::sext(result & 0xFFFF_FFFF, SextInputSize::Octets4);
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result_extended)
    }

    /// Multiply two registers and get a 32-bit value
    ///
    /// Opcode: 192
    pub fn mul_32(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let result = vm_state
            .read_rs1(ins)?
            .wrapping_mul(vm_state.read_rs2(ins)?);
        let result_extended = VMUtils::sext(result & 0xFFFF_FFFF, SextInputSize::Octets4);
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result_extended)
    }

    /// Divide unsigned and get a 32-bit value
    ///
    /// Opcode: 193
    pub fn div_u_32(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let dividend = vm_state.read_rs1(ins)? & 0xFFFF_FFFF;
        let divisor = vm_state.read_rs2(ins)? & 0xFFFF_FFFF;
        let result = if divisor == 0 {
            u64::MAX
        } else {
            VMUtils::sext(dividend / divisor, SextInputSize::Octets4)
        };
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result)
    }

    /// Divide signed and get a 32-bit value
    ///
    /// Opcode: 194
    pub fn div_s_32(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let dividend = VMUtils::u32_to_i32((vm_state.read_rs1(ins)? & 0xFFFF_FFFF) as u32);
        let divisor = VMUtils::u32_to_i32((vm_state.read_rs2(ins)? & 0xFFFF_FFFF) as u32);

        let result = if divisor == 0 {
            u64::MAX
        } else if dividend == i32::MIN && divisor == -1 {
            VMUtils::i64_to_u64(dividend as i64)
        } else {
            VMUtils::i64_to_u64((dividend / divisor) as i64)
        };
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result)
    }

    /// Remainder unsigned and get a 32-bit value
    ///
    /// Opcode: 195
    pub fn rem_u_32(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let dividend = vm_state.read_rs1(ins)? & 0xFFFF_FFFF;
        let divisor = vm_state.read_rs2(ins)? & 0xFFFF_FFFF;
        let result = if divisor == 0 {
            VMUtils::sext(dividend, SextInputSize::Octets4)
        } else {
            VMUtils::sext(dividend % divisor, SextInputSize::Octets4)
        };
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result)
    }

    /// Remainder signed and get a 32-bit value
    ///
    /// Opcode: 196
    pub fn rem_s_32(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let dividend = VMUtils::u32_to_i32((vm_state.read_rs1(ins)? & 0xFFFF_FFFF) as u32);
        let divisor = VMUtils::u32_to_i32((vm_state.read_rs2(ins)? & 0xFFFF_FFFF) as u32);
        let result = if dividend == i32::MIN && divisor == -1 {
            0
        } else {
            VMUtils::i64_to_u64(VMUtils::smod_32(dividend, divisor) as i64)
        };
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result)
    }

    /// Shift left logical and get a 32-bit value
    ///
    /// Opcode: 197
    pub fn shlo_l_32(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let shift = vm_state.read_rs2(ins)? & 0x1F; // mod 32
        let result = vm_state.read_rs1(ins)? << shift;
        let result_extended = VMUtils::sext(result & 0xFFFF_FFFF, SextInputSize::Octets4);
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result_extended)
    }

    /// Shift right logical and get a 32-bit value
    ///
    /// Opcode: 198
    pub fn shlo_r_32(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let shift = vm_state.read_rs2(ins)? & 0x1F; // mod 32
        let result = (vm_state.read_rs1(ins)? & 0xFFFF_FFFF) >> shift;
        let result_extended = VMUtils::sext(result, SextInputSize::Octets4);
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result_extended)
    }

    /// Shift right arithmetic and get a 32-bit value
    ///
    /// Opcode: 199
    pub fn shar_r_32(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let shift = vm_state.read_rs2(ins)? & 0x1F; // mod 32
        let value = VMUtils::u32_to_i32(((vm_state.read_rs1(ins)?) & 0xFFFF_FFFF) as u32);
        let result = value >> shift;
        let result_u = VMUtils::i64_to_u64(result as i64);
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result_u)
    }

    /// Add two registers and get a 64-bit value
    ///
    /// Opcode: 200
    pub fn add_64(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let result = vm_state
            .read_rs1(ins)?
            .wrapping_add(vm_state.read_rs2(ins)?);
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result)
    }

    /// Subtract two registers and get a 64-bit value
    ///
    /// Opcode: 201
    pub fn sub_64(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let result = vm_state
            .read_rs1(ins)?
            .wrapping_sub(vm_state.read_rs2(ins)?);
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result)
    }

    /// Multiply two registers and get a 64-bit value
    ///
    /// Opcode: 202
    pub fn mul_64(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let result = vm_state
            .read_rs1(ins)?
            .wrapping_mul(vm_state.read_rs2(ins)?);
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result)
    }

    /// Divide unsigned and get a 64-bit value
    ///
    /// Opcode: 203
    pub fn div_u_64(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let dividend = vm_state.read_rs1(ins)?;
        let divisor = vm_state.read_rs2(ins)?;
        let result = if divisor == 0 {
            u64::MAX
        } else {
            dividend / divisor
        };
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result)
    }

    /// Divide signed and get a 64-bit value
    ///
    /// Opcode: 204
    pub fn div_s_64(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let dividend = VMUtils::u64_to_i64(vm_state.read_rs1(ins)?);
        let divisor = VMUtils::u64_to_i64(vm_state.read_rs2(ins)?);

        let result = if divisor == 0 {
            u64::MAX
        } else if dividend == i64::MIN && divisor == -1 {
            vm_state.read_rs1(ins)?
        } else {
            VMUtils::i64_to_u64(dividend / divisor)
        };
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result)
    }

    /// Remainder unsigned and get a 64-bit value
    ///
    /// Opcode: 205
    pub fn rem_u_64(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let dividend = vm_state.read_rs1(ins)?;
        let divisor = vm_state.read_rs2(ins)?;
        let result = if divisor == 0 {
            dividend
        } else {
            dividend % divisor
        };
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result)
    }

    /// Remainder signed and get a 64-bit value
    ///
    /// Opcode: 206
    pub fn rem_s_64(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let dividend = VMUtils::u64_to_i64(vm_state.read_rs1(ins)?);
        let divisor = VMUtils::u64_to_i64(vm_state.read_rs2(ins)?);
        let result = if dividend == i64::MIN && divisor == -1 {
            0
        } else {
            VMUtils::i64_to_u64(VMUtils::smod_64(dividend, divisor))
        };
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result)
    }

    /// Shift left logical and get a 64-bit value
    ///
    /// Opcode: 207
    pub fn shlo_l_64(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let shift = vm_state.read_rs2(ins)? & 0x3F; // mod 64
        let result = vm_state.read_rs1(ins)? << shift;
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result)
    }

    /// Shift right logical and get a 64-bit value
    ///
    /// Opcode: 208
    pub fn shlo_r_64(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let shift = vm_state.read_rs2(ins)? & 0x3F; // mod 64
        let result = vm_state.read_rs1(ins)? >> shift;
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result)
    }

    /// Shift right arithmetic and get a 64-bit value
    ///
    /// Opcode: 209
    pub fn shar_r_64(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let shift = vm_state.read_rs2(ins)? & 0x3F; // mod 64
        let value = VMUtils::u64_to_i64(vm_state.read_rs1(ins)?);
        let result = value >> shift;
        let result_u = VMUtils::i64_to_u64(result);
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result_u)
    }

    /// Bitwise AND of two registers
    ///
    /// Opcode: 210
    pub fn and(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let result = vm_state.read_rs1(ins)? & vm_state.read_rs2(ins)?;
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result)
    }

    /// Bitwise XOR of two registers
    ///
    /// Opcode: 211
    pub fn xor(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let result = vm_state.read_rs1(ins)? ^ vm_state.read_rs2(ins)?;
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result)
    }

    /// Bitwise OR of two registers
    ///
    /// Opcode: 212
    pub fn or(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let result = vm_state.read_rs1(ins)? | vm_state.read_rs2(ins)?;
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result)
    }

    /// Multiply upper (signed * signed)
    ///
    /// Opcode: 213
    pub fn mul_upper_s_s(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let rs1_val_s = VMUtils::u64_to_i64(vm_state.read_rs1(ins)?);
        let rs2_val_s = VMUtils::u64_to_i64(vm_state.read_rs2(ins)?);
        let result = ((rs1_val_s as i128 * rs2_val_s as i128) >> 64) as i64;
        let result_u = VMUtils::i64_to_u64(result);
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result_u)
    }

    /// Multiply upper (unsigned * unsigned)
    ///
    /// Opcode: 214
    pub fn mul_upper_u_u(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let rs1_val = vm_state.read_rs1(ins)?;
        let rs2_val = vm_state.read_rs2(ins)?;
        let result = ((rs1_val as u128 * rs2_val as u128) >> 64) as u64;
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result)
    }

    /// Multiply upper (signed * unsigned)
    ///
    /// Opcode: 215
    pub fn mul_upper_s_u(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let rs1_val_s = VMUtils::u64_to_i64(vm_state.read_rs1(ins)?);
        let rs2_val = vm_state.read_rs2(ins)?;
        let result = ((rs1_val_s as i128 * rs2_val as i128) >> 64) as i64;
        let result_u = VMUtils::i64_to_u64(result);
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result_u)
    }

    /// Set if less than (unsigned)
    ///
    /// Opcode: 216
    pub fn set_lt_u(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let rs1_val = vm_state.read_rs1(ins)?;
        let rs2_val = vm_state.read_rs2(ins)?;
        let result = if rs1_val < rs2_val { 1 } else { 0 };
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result)
    }

    /// Set if less than (signed)
    ///
    /// Opcode: 217
    pub fn set_lt_s(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let rs1_val_s = VMUtils::u64_to_i64(vm_state.read_rs1(ins)?);
        let rs2_val_s = VMUtils::u64_to_i64(vm_state.read_rs2(ins)?);
        let result = if rs1_val_s < rs2_val_s { 1 } else { 0 };
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result)
    }

    /// Conditional move if zero
    ///
    /// Opcode: 218
    pub fn cmov_iz(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let rs2_val = vm_state.read_rs2(ins)?;
        let result = if rs2_val == 0 {
            vm_state.read_rs1(ins)?
        } else {
            vm_state.read_rd(ins)?
        };
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result)
    }

    /// Conditional move if not zero
    ///
    /// Opcode: 219
    pub fn cmov_nz(
        vm_state: &VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let rs2_val = vm_state.read_rs2(ins)?;
        let result = if rs2_val != 0 {
            vm_state.read_rs1(ins)?
        } else {
            vm_state.read_rd(ins)?
        };
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result)
    }

    /// Rotate left logical a 64-bit value
    ///
    /// Opcode: 220
    pub fn rot_l_64(
        vm_state: &mut VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let rotate = reg_to_u32(vm_state.read_rs2(ins)?);
        let result = vm_state.read_rs1(ins)?.rotate_left(rotate);
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result)
    }

    /// Rotate left logical a 32-bit value
    ///
    /// Opcode: 221
    pub fn rot_l_32(
        vm_state: &mut VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let rotate = reg_to_u32(vm_state.read_rs2(ins)?);
        let result = VMUtils::sext(
            reg_to_u32(vm_state.read_rs1(ins)?).rotate_left(rotate),
            SextInputSize::Octets4,
        );
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result)
    }

    /// Rotate right logical a 64-bit value
    ///
    /// Opcode: 222
    pub fn rot_r_64(
        vm_state: &mut VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let rotate = reg_to_u32(vm_state.read_rs2(ins)?);
        let result = vm_state.read_rs1(ins)?.rotate_right(rotate);
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result)
    }

    /// Rotate right logical a 32-bit value
    ///
    /// Opcode: 223
    pub fn rot_r_32(
        vm_state: &mut VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let rotate = reg_to_u32(vm_state.read_rs2(ins)?);
        let result = VMUtils::sext(
            reg_to_u32(vm_state.read_rs1(ins)?).rotate_right(rotate),
            SextInputSize::Octets4,
        );
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result)
    }

    /// Bitwise AND with the inverse of the second register.
    ///
    /// Opcode: 224
    pub fn and_inv(
        vm_state: &mut VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let result = vm_state.read_rs1(ins)? & !vm_state.read_rs2(ins)?;
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result)
    }

    /// Bitwise OR with the inverse of the second register.
    ///
    /// Opcode: 225
    pub fn or_inv(
        vm_state: &mut VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let result = vm_state.read_rs1(ins)? | !vm_state.read_rs2(ins)?;
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result)
    }

    /// Bitwise XNOR of two registers.
    ///
    /// Opcode: 226
    pub fn xnor(
        vm_state: &mut VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let result = !(vm_state.read_rs1(ins)? ^ vm_state.read_rs2(ins)?);
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result)
    }

    /// Return the maximum of two signed 64-bit register values
    ///
    /// Opcode: 227
    pub fn max(
        vm_state: &mut VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let rs1_val = VMUtils::u64_to_i64(vm_state.read_rs1(ins)?);
        let rs2_val = VMUtils::u64_to_i64(vm_state.read_rs2(ins)?);
        let result = VMUtils::i64_to_u64(rs1_val.max(rs2_val));
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result)
    }

    /// Return the maximum of two unsigned 64-bit register values
    ///
    /// Opcode: 228
    pub fn max_u(
        vm_state: &mut VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let rs1_val = vm_state.read_rs1(ins)?;
        let rs2_val = vm_state.read_rs2(ins)?;
        let result = rs1_val.max(rs2_val);
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result)
    }

    /// Return the minimum of two signed 64-bit register values
    ///
    /// Opcode: 229
    pub fn min(
        vm_state: &mut VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let rs1_val = VMUtils::u64_to_i64(vm_state.read_rs1(ins)?);
        let rs2_val = VMUtils::u64_to_i64(vm_state.read_rs2(ins)?);
        let result = VMUtils::i64_to_u64(rs1_val.min(rs2_val));
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result)
    }

    /// Return the minimum of two unsigned 64-bit register values
    ///
    /// Opcode: 230
    pub fn min_u(
        vm_state: &mut VMState,
        program_state: &ProgramState,
        ins: &Instruction,
    ) -> Result<SingleStepResult, VMCoreError> {
        let rs1_val = vm_state.read_rs1(ins)?;
        let rs2_val = vm_state.read_rs2(ins)?;
        let result = rs1_val.min(rs2_val);
        continue_with_reg_write!(vm_state.pc, program_state, ins.rd()?, result)
    }
}

#[cfg(test)]
mod jump_tests {
    use crate::{
        interpreter::Interpreter,
        program::{instruction::opcode::Opcode, loader::test_program_blobs::load_program_state},
        state::vm_state::VMState,
    };
    use fr_pvm_types::exit_reason::ExitReason;
    use std::error::Error;

    /// Runs `Ψ` from index 0 on a blob with an empty jump table, the instruction data `c` and the opcode bitmask `k`.
    fn run_from_start(
        instruction_data: &[u8],
        opcode_bitmask: &[bool],
    ) -> Result<(ExitReason, u64), Box<dyn Error>> {
        let program_state = load_program_state(instruction_data, opcode_bitmask)?;
        let mut vm_state = VMState {
            gas_counter: 100,
            ..Default::default()
        };
        let result = Interpreter::invoke_general(&mut vm_state, &program_state)?;
        Ok((result.exit_reason, result.exiting_instruction_pc))
    }

    #[test]
    fn test_branch_not_taken_panics_when_next_is_not_block_start() -> Result<(), Box<dyn Error>> {
        // `branch_ne_imm r0, 0, +0` is not taken, and its next index 3 is the end of `c`
        let instruction_data = [Opcode::BRANCH_NE_IMM as u8, 0, 0];
        let (exit_reason, exiting_pc) = run_from_start(&instruction_data, &[true, false, false])?;
        assert_eq!(exit_reason, ExitReason::Panic);
        assert_eq!(exiting_pc, 0);
        Ok(())
    }

    #[test]
    fn test_fallthrough_panics_at_end_of_code() -> Result<(), Box<dyn Error>> {
        // `sjump` to index 1, the end of `c`, which is not a block start
        let (exit_reason, exiting_pc) = run_from_start(&[Opcode::FALLTHROUGH as u8], &[true])?;
        assert_eq!(exit_reason, ExitReason::Panic);
        assert_eq!(exiting_pc, 0);
        Ok(())
    }
}

#[cfg(test)]
mod memory_access_tests {
    use crate::{
        interpreter::Interpreter,
        program::{instruction::opcode::Opcode, loader::test_program_blobs::load_program_state},
        state::{
            memory::{AccessType, Memory},
            vm_state::VMState,
        },
    };
    use fr_pvm_types::{
        common::MemAddress,
        constants::{MEMORY_SIZE, PAGE_SIZE},
        exit_reason::ExitReason,
    };
    use std::error::Error;

    /// Runs `Ψ` on `opcode r0, -2` and then `trap`, with the last page of a `2^32`-octet memory set to `last_page_access`.
    /// The 1-octet immediate `-2` sign-extends to `2^64 - 2`, so a 4-octet `opcode` accesses `2^32 - 2` to `2^32 + 1`.
    fn run_access_across_2_32(
        opcode: Opcode,
        last_page_access: AccessType,
    ) -> Result<ExitReason, Box<dyn Error>> {
        let program_state = load_program_state(
            &[opcode as u8, 0, 0xFE, Opcode::TRAP as u8],
            &[true, false, false, true],
        )?;
        let mut memory = Memory::new(MEMORY_SIZE, PAGE_SIZE);
        let last_page_index = MEMORY_SIZE / PAGE_SIZE - 1;
        memory.set_page_range_access(last_page_index..last_page_index + 1, last_page_access)?;
        let mut vm_state = VMState {
            gas_counter: 100,
            memory,
            ..Default::default()
        };
        Ok(Interpreter::invoke_general(&mut vm_state, &program_state)?.exit_reason)
    }

    #[test]
    fn test_load_and_store_across_2_32() -> Result<(), Box<dyn Error>> {
        let last_page_address = (MEMORY_SIZE - PAGE_SIZE) as MemAddress;
        for opcode in [Opcode::LOAD_U32, Opcode::STORE_U32] {
            // The lowest inaccessible index is in the last page
            assert_eq!(
                run_access_across_2_32(opcode, AccessType::Inaccessible)?,
                ExitReason::PageFault(last_page_address),
                "{opcode:?}"
            );
            // The lowest inaccessible index is `2^32`, which wraps to address 0
            assert_eq!(
                run_access_across_2_32(opcode, AccessType::ReadWrite)?,
                ExitReason::Panic,
                "{opcode:?}"
            );
        }
        Ok(())
    }
}

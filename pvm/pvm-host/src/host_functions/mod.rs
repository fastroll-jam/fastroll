use crate::{
    context::AccumulateHostContext, error::HostCallError,
    host_functions::host_function_gas_costs::UNKNOWN_HOST_CALL_GAS, macros::*,
};
use fr_common::{ServiceId, UnsignedGas};
use fr_pvm_core::state::{
    state_change::HostCallVMStateChange,
    vm_state::{RegIndex, VMState},
};
use fr_pvm_types::{common::RegValue, exit_reason::ExitReason};
use fr_state::provider::HostStateProvider;
use std::sync::Arc;

pub mod accumulate;
pub mod debug;
pub mod general;
pub mod host_function_gas_costs;
pub mod refine;
#[cfg(test)]
pub(crate) mod test_utils;

#[repr(u64)]
#[derive(Debug)]
pub enum HostCallReturnCode {
    /// An item does not exist.
    NONE = u64::MAX,
    /// Name unknown.
    WHAT = u64::MAX - 1,
    /// The inner PVM memory index provided for reading/writing is not accessible.
    OOB = u64::MAX - 2,
    /// Index unknown.
    WHO = u64::MAX - 3,
    /// Storage full or resource already allocated.
    FULL = u64::MAX - 4,
    /// Core index unknown.
    CORE = u64::MAX - 5,
    /// Insufficient funds.
    CASH = u64::MAX - 6,
    /// Gas limit too low.
    LOW = u64::MAX - 7,
    /// The item is already solicited, cannot be forgotten or the operation is invalid due to privilege level.
    HUH = u64::MAX - 8,
    /// The return value indicating general success.
    OK = 0,
}

#[repr(u32)]
pub enum InnerPVMResultConstant {
    /// Normal halt
    HALT = 0,
    /// Panic
    PANIC = 1,
    /// Page fault
    FAULT = 2,
    /// Host-call fault
    HOST = 3,
    /// out of gas
    OOG = 4,
}

#[derive(Default, Debug, PartialEq)]
pub struct HostCallResult {
    pub exit_reason: ExitReason,
    pub vm_change: HostCallVMStateChange,
}

impl HostCallResult {
    fn continue_with_vm_change(vm_change: HostCallVMStateChange) -> Self {
        Self {
            exit_reason: ExitReason::Continue,
            vm_change,
        }
    }

    pub fn continue_with_return_code_and_gas(
        code: HostCallReturnCode,
        gas_charge: UnsignedGas,
    ) -> Self {
        Self {
            exit_reason: ExitReason::Continue,
            vm_change: HostCallVMStateChange {
                gas_charge,
                r7_write: Some(code as RegValue),
                ..Default::default()
            },
        }
    }

    pub fn panic_with_gas(gas_charge: UnsignedGas) -> Self {
        Self {
            exit_reason: ExitReason::Panic,
            vm_change: HostCallVMStateChange {
                gas_charge,
                ..Default::default()
            },
        }
    }

    pub fn out_of_gas_with_gas(gas_charge: UnsignedGas) -> Self {
        Self {
            exit_reason: ExitReason::OutOfGas,
            vm_change: HostCallVMStateChange {
                gas_charge,
                ..Default::default()
            },
        }
    }
}

/// Charges `M_∅` and returns `WHAT` for a host call that is unknown or not available in the invocation.
pub fn host_unknown(vm: &VMState) -> Result<HostCallResult, HostCallError> {
    let gas = UNKNOWN_HOST_CALL_GAS;
    check_out_of_gas!(vm.gas_counter, gas);
    continue_what!(gas)
}

/// Resolves the service in register `index` for an accumulate host call that mutates it.
/// Gives `WHO` if the service doesn't exist, and `HUH` if the accumulate host is neither the service nor its effective supervisor.
pub(crate) async fn resolve_service_to_mutate<S: HostStateProvider>(
    vm: &VMState,
    index: RegIndex,
    x: &mut AccumulateHostContext<S>,
    state_provider: Arc<S>,
) -> Result<Result<ServiceId, HostCallReturnCode>, HostCallError> {
    let Some(service_id) = read_reg_as_service_id_or_caller(vm, index, x.accumulate_host) else {
        return Ok(Err(HostCallReturnCode::WHO));
    };
    let Some(effective_supervisor) = x
        .partial_state
        .accounts_sandbox
        .effective_supervisor(state_provider, service_id)
        .await?
    else {
        return Ok(Err(HostCallReturnCode::WHO));
    };
    if ![service_id, effective_supervisor].contains(&x.accumulate_host) {
        return Ok(Err(HostCallReturnCode::HUH));
    }
    Ok(Ok(service_id))
}

/// Reads register `index` as the id of a service, where `2^64 − 1` names the service that makes the host call.
/// Returns `None` for any other value of `2^32` or more, which names no service.
pub(crate) fn read_reg_as_service_id_or_caller(
    vm: &VMState,
    index: RegIndex,
    caller: ServiceId,
) -> Option<ServiceId> {
    if vm.read_reg(index) == RegValue::MAX {
        return Some(caller);
    }
    vm.read_reg_as_service_id(index).ok()
}

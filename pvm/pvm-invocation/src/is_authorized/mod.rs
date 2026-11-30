use crate::error::PVMInvokeError;
use fr_codec::prelude::*;
use fr_common::{
    workloads::WorkExecutionResult, CoreIndex, UnsignedGas, IS_AUTHORIZED_GAS_PER_WORK_PACKAGE,
    MAX_IS_AUTHORIZED_CODE_SIZE,
};
use fr_pvm_host::context::{InvocationContext, IsAuthorizedHostContext};
use fr_pvm_interface::invoke::{InvocationType, PVMInterface, PVMInvocationResult};
use fr_pvm_types::{constants::IS_AUTHORIZED_INITIAL_PC, invoke_args::IsAuthorizedInvokeArgs};
use fr_state::{manager::StateManager, types::Timeslot};
use std::sync::Arc;

/// `Ψ_M` invocation function arguments for `Ψ_I`
struct IsAuthorizedVmArgs {
    /// `c`: Core index to process the work package
    pub core_index: CoreIndex,
}

impl JamEncode for IsAuthorizedVmArgs {
    fn size_hint(&self) -> usize {
        2
    }

    fn encode_to<T: JamOutput>(&self, dest: &mut T) -> Result<(), JamCodecError> {
        self.core_index.encode_to_fixed(dest, 2)
    }
}

pub struct IsAuthorizedResult {
    pub gas_used: UnsignedGas,
    pub work_execution_result: WorkExecutionResult,
}

impl From<PVMInvocationResult> for IsAuthorizedResult {
    fn from(result: PVMInvocationResult) -> Self {
        Self {
            gas_used: result.gas_used,
            work_execution_result: WorkExecutionResult::from(result.output),
        }
    }
}

impl IsAuthorizedResult {
    pub fn bad() -> Self {
        Self {
            gas_used: 0,
            work_execution_result: WorkExecutionResult::bad(),
        }
    }

    pub fn big() -> Self {
        Self {
            gas_used: 0,
            work_execution_result: WorkExecutionResult::big(),
        }
    }
}

pub struct IsAuthorizedInvocation;
impl IsAuthorizedInvocation {
    /// IsAuthorized invocation function
    ///
    /// # Arguments
    ///
    /// * `state_manager` - State manager to access to the global state. This is only used for the code data lookup.
    /// * `args` - IsAuthorized arguments
    ///
    /// Represents `Ψ_I` of the GP
    pub async fn is_authorized(
        state_manager: Arc<StateManager>,
        args: &IsAuthorizedInvokeArgs,
    ) -> Result<IsAuthorizedResult, PVMInvokeError> {
        tracing::info!("Ψ_I (is_authorized) invoked.");

        // Retrieve the authorization code, a standard JAM program blob, via the historical lookup `Λ`
        let Some(auth_code) = state_manager
            .lookup_historical_preimage(
                args.package.authorizer_service_id,
                &Timeslot(args.package.context.lookup_anchor_timeslot),
                &args.package.auth_code_hash,
            )
            .await?
        else {
            tracing::warn!("IsAuthorized code not found.");
            return Ok(IsAuthorizedResult::bad());
        };

        // The limit covers the whole blob, including its metadata
        if auth_code.len() > MAX_IS_AUTHORIZED_CODE_SIZE {
            tracing::warn!("IsAuthorized code exceeds maximum allowed.");
            return Ok(IsAuthorizedResult::big());
        }

        let vm_args = IsAuthorizedVmArgs {
            core_index: args.core_idx,
        };

        let result = PVMInterface::invoke_with_args(
            state_manager,
            args.package.authorizer_service_id,
            &auth_code,
            &InvocationType::IsAuthorized,
            IS_AUTHORIZED_INITIAL_PC,
            IS_AUTHORIZED_GAS_PER_WORK_PACKAGE,
            &vm_args.encode()?,
            &mut InvocationContext::X_I(IsAuthorizedHostContext::new(args.clone())),
            None,
        )
        .await?;

        Ok(IsAuthorizedResult::from(result))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::{add_code_preimage, trap_program_filled_with_metadata};
    use fr_common::workloads::WorkPackage;
    use fr_state::test_utils::init_db_and_manager;
    use std::error::Error;

    #[tokio::test]
    async fn test_is_authorized_limits_auth_code_size_including_metadata(
    ) -> Result<(), Box<dyn Error>> {
        let temp_dir = tempfile::tempdir()?;
        let (_header_db, state_manager) = init_db_and_manager(temp_dir.path().join("db"));
        let state_manager = Arc::new(state_manager);

        // The `trap` runs and panics within `W_A`, but metadata past `W_A` makes the code too big
        // Its basic block costs at least 1 gas, which tells the run from a `Y` failure that panics with no gas used
        for (auth_code_len, expected_result, expected_gas_used) in [
            (
                MAX_IS_AUTHORIZED_CODE_SIZE,
                WorkExecutionResult::panic(),
                1..=IS_AUTHORIZED_GAS_PER_WORK_PACKAGE,
            ),
            (
                MAX_IS_AUTHORIZED_CODE_SIZE + 1,
                WorkExecutionResult::big(),
                0..=0,
            ),
        ] {
            let auth_code = trap_program_filled_with_metadata(auth_code_len)?;
            let package = WorkPackage {
                auth_code_hash: add_code_preimage(&state_manager, 0, auth_code).await?,
                ..Default::default()
            };

            let result = IsAuthorizedInvocation::is_authorized(
                state_manager.clone(),
                &IsAuthorizedInvokeArgs {
                    package,
                    core_idx: 0,
                },
            )
            .await?;

            assert_eq!(
                result.work_execution_result, expected_result,
                "auth code of {auth_code_len} octets"
            );
            assert!(
                expected_gas_used.contains(&result.gas_used),
                "auth code of {auth_code_len} octets uses {} gas",
                result.gas_used
            );
        }
        Ok(())
    }
}

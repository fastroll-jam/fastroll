pub mod pipeline;
pub mod utils;

use crate::error::PVMInvokeError;
use fr_codec::prelude::*;
use fr_common::{
    Balance, Hash32, Octets, ServiceId, TimeslotIndex, UnsignedGas, HASH_SIZE,
    MAX_SERVICE_CODE_SIZE,
};
use fr_pvm_host::{
    context::{
        partial_state::{AccountBalance, AccumulatePartialState},
        AccumulateHostContext, AccumulateHostContextPair, InvocationContext,
    },
    error::HostCallError::InvalidContext,
};
use fr_pvm_interface::invoke::{InvocationType, PVMInterface, PVMInvocationOutput};
use fr_pvm_types::{
    constants::ACCUMULATE_INITIAL_PC,
    invoke_args::{AccumulateInvokeArgs, DeferredTransfer},
    invoke_results::AccumulationOutputHash,
};
use fr_state::{manager::StateManager, provider::HostStateProvider};
use std::{collections::HashSet, marker::PhantomData, sync::Arc};
use tracing::instrument;

/// `Ψ_M` invocation function arguments for `Ψ_A`
#[derive(JamEncode)]
struct AccumulateVMArgs {
    /// Current timeslot index
    timeslot_index: TimeslotIndex,
    /// `s` of `AccumulateInvokeArgs`
    accumulate_host: ServiceId,
    /// Length of **`i`** of `AccumulateInvokeArgs`
    accumulate_input_len: usize,
}

pub struct AccumulateResult<S: HostStateProvider> {
    /// **`e`**: The posterior partial state
    pub partial_state: AccumulatePartialState<S>,
    /// **`t`**: All transfers deferred by a single-service accumulation
    pub deferred_transfers: Vec<DeferredTransfer>,
    /// `y`: Accumulation result hash
    pub yielded_accumulate_hash: Option<AccumulationOutputHash>,
    /// `u`: Amount of gas used by a single-service accumulation
    pub gas_used: UnsignedGas,
    /// **`p`**: Provided preimage entries during accumulation
    pub provided_preimages: HashSet<(ServiceId, Octets)>,
    pub accumulate_host: ServiceId,
}

impl<S: HostStateProvider> Default for AccumulateResult<S> {
    fn default() -> Self {
        Self {
            partial_state: AccumulatePartialState::default(),
            deferred_transfers: Vec::new(),
            yielded_accumulate_hash: None,
            gas_used: UnsignedGas::default(),
            provided_preimages: HashSet::new(),
            accumulate_host: ServiceId::default(),
        }
    }
}

pub struct AccumulateInvocation<S> {
    _phantom: PhantomData<S>,
}
impl<S: HostStateProvider> AccumulateInvocation<S> {
    async fn receive_deferred_transfers(
        state_manager: Arc<StateManager>,
        partial_state: &mut AccumulatePartialState<StateManager>,
        accumulate_host: ServiceId,
        account_balance: AccountBalance,
        recv_amount: Balance,
    ) -> Result<(), PVMInvokeError> {
        if recv_amount == 0 {
            return Ok(());
        }
        // Add the received amount to the partial state of the accumulate host, capped at `2^64-1`.
        partial_state
            .saturating_add_account_balance(
                state_manager,
                accumulate_host,
                account_balance,
                recv_amount,
            )
            .await?;
        tracing::debug!(
            "Deferred transfers: s={accumulate_host} received {recv_amount} to its {account_balance:?} balance"
        );
        Ok(())
    }

    /// Accumulate invocation function
    ///
    /// # Arguments
    ///
    /// * `state_manager` - A handle to a `StateManager` to access to the global state.
    /// * `partial_state` - Partial state copied from the state manager that is free to be read and updated during the accumulation.
    /// * `args` - Accumulate entry-point function arguments.
    ///
    /// Represents `Ψ_A` of the GP
    #[instrument(level = "debug", skip_all, name = "acc")]
    pub(crate) async fn accumulate(
        state_manager: Arc<StateManager>,
        mut partial_state: AccumulatePartialState<StateManager>,
        args: &AccumulateInvokeArgs,
    ) -> Result<Option<AccumulateResult<StateManager>>, PVMInvokeError> {
        tracing::info!("Ψ_A (accumulate) invoked. s={}", args.accumulate_host);

        // Check if the accumulate host exists either in the global state or the partial state
        // and is not ejected.
        let accumulate_host_exists = partial_state
            .accounts_sandbox
            .account_exists_active(state_manager.clone(), args.accumulate_host)
            .await?;
        if !accumulate_host_exists {
            tracing::debug!("Accumulate host ({}) does not exist", args.accumulate_host);
            return Ok(None);
        }

        // Update the balances of the accumulate host in the partial state to apply deferred transfers
        for (account_balance, recv_amount) in [
            (
                AccountBalance::Regular,
                args.inputs.regular_balance_credit(),
            ),
            (
                AccountBalance::Supervisor,
                args.inputs.supervisor_balance_credit(),
            ),
        ] {
            Self::receive_deferred_transfers(
                state_manager.clone(),
                &mut partial_state,
                args.accumulate_host,
                account_balance,
                recv_amount,
            )
            .await?;
        }

        // The service code, a standard JAM program blob
        let Some(service_code) = partial_state
            .accounts_sandbox
            .get_account_code(state_manager.clone(), args.accumulate_host)
            .await?
        else {
            tracing::warn!(
                "Accumulate service code not found. s={}",
                args.accumulate_host
            );
            // Early exit; propagate partial state mutations (e.g., received transfers amount)
            // Here, retain only the changes by the accumulate host since we don't want to overwrite
            // the partial_state_union with the given partial_state arg, which might have been updated
            // by other service's accumulation.
            partial_state
                .accounts_sandbox
                .retain(|service_id, _| *service_id == args.accumulate_host);
            return Ok(Some(AccumulateResult {
                partial_state,
                accumulate_host: args.accumulate_host,
                ..Default::default()
            }));
        };

        // The limit covers the whole blob, including its metadata
        let code_len = service_code.len();
        if code_len > MAX_SERVICE_CODE_SIZE {
            tracing::warn!("Accumulate service code exceeds maximum allowed.");
            // Early exit; propagate partial state mutations (e.g., received transfers amount)
            // Here, retain only the changes by the accumulate host since we don't want to overwrite
            // the partial_state_union with the given partial_state arg, which might have been updated
            // by other service's accumulation.
            partial_state
                .accounts_sandbox
                .retain(|service_id, _| *service_id == args.accumulate_host);
            return Ok(Some(AccumulateResult {
                partial_state,
                accumulate_host: args.accumulate_host,
                ..Default::default()
            }));
        }
        tracing::debug!("Account code length: {code_len} octets");

        let epoch_entropy = state_manager.get_epoch_entropy().await?;
        let curr_entropy = epoch_entropy.current(); // TODO: ensure this value is post entropy accumulation (`η0′`).

        let vm_args = AccumulateVMArgs {
            timeslot_index: args.curr_timeslot_index,
            accumulate_host: args.accumulate_host,
            accumulate_input_len: args.inputs.inputs().len(),
        };

        let ctx = AccumulateHostContext::new(
            state_manager.clone(),
            partial_state,
            args.accumulate_host,
            curr_entropy.clone(),
            args.curr_timeslot_index,
            args.clone(),
        )
        .await?;
        let ctx_pair = AccumulateHostContextPair {
            x: Box::new(ctx.clone()),
            y: Box::new(ctx),
        };
        let mut accumulate_ctx = InvocationContext::X_A(ctx_pair);

        let result = PVMInterface::invoke_with_args(
            state_manager,
            args.accumulate_host,
            &service_code,
            &InvocationType::Accumulate,
            ACCUMULATE_INITIAL_PC,
            args.gas_limit,
            &vm_args.encode()?,
            &mut accumulate_ctx,
            Some(args.curr_timeslot_index),
        )
        .await?;

        let InvocationContext::X_A(pair) = accumulate_ctx else {
            return Err(PVMInvokeError::HostCallError(InvalidContext));
        };
        let AccumulateHostContextPair { x, y } = pair;

        match result.output {
            PVMInvocationOutput::Output(output) => {
                let accumulate_result_hash = if output.len() == HASH_SIZE {
                    Some(Hash32::decode(&mut output.as_slice())?)
                } else {
                    x.yielded_accumulate_hash
                };

                Ok(Some(AccumulateResult {
                    partial_state: x.partial_state,
                    deferred_transfers: x.deferred_transfers,
                    yielded_accumulate_hash: accumulate_result_hash,
                    gas_used: result.gas_used,
                    accumulate_host: x.accumulate_host,
                    provided_preimages: x.provided_preimages,
                }))
            }
            PVMInvocationOutput::OutputUnavailable => Ok(Some(AccumulateResult {
                partial_state: x.partial_state,
                deferred_transfers: x.deferred_transfers,
                yielded_accumulate_hash: x.yielded_accumulate_hash,
                gas_used: result.gas_used,
                accumulate_host: x.accumulate_host,
                provided_preimages: x.provided_preimages,
            })),
            PVMInvocationOutput::OutOfGas(_) | PVMInvocationOutput::Panic(_) => {
                Ok(Some(AccumulateResult {
                    partial_state: y.partial_state,
                    deferred_transfers: y.deferred_transfers,
                    yielded_accumulate_hash: y.yielded_accumulate_hash,
                    gas_used: result.gas_used, // Note: taking gas usage from the `x` context
                    accumulate_host: x.accumulate_host,
                    provided_preimages: y.provided_preimages,
                }))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fr_pvm_types::invoke_args::AccumulateInputs;
    use fr_state::{test_utils::init_db_and_manager, types::AccountMetadata};
    use std::error::Error;

    #[tokio::test]
    async fn test_accumulate_credits_deferred_transfers_without_code() -> Result<(), Box<dyn Error>>
    {
        let accumulate_host = 1;
        let temp_dir = tempfile::tempdir()?;
        let (_header_db, state_manager) = init_db_and_manager(temp_dir.path().join("db"));
        let state_manager = Arc::new(state_manager);
        state_manager
            .add_account_metadata(
                accumulate_host,
                AccountMetadata {
                    balance: 100,
                    supervisor_balance: 200,
                    ..Default::default()
                },
            )
            .await?;
        let transfer_of = |credits_supervisor_balance, amount| DeferredTransfer {
            from: 2,
            to: accumulate_host,
            credits_supervisor_balance,
            amount,
            memo: Default::default(),
            gas_limit: 0,
        };

        let mut result = AccumulateInvocation::<StateManager>::accumulate(
            state_manager.clone(),
            AccumulatePartialState::default(),
            &AccumulateInvokeArgs {
                accumulate_host,
                inputs: AccumulateInputs::new(
                    vec![
                        transfer_of(false, 3),
                        transfer_of(true, 5),
                        transfer_of(false, 4),
                    ],
                    vec![],
                ),
                ..Default::default()
            },
        )
        .await?
        .ok_or("The accumulate host exists")?;

        let balances = result
            .partial_state
            .accounts_sandbox
            .get_account_metadata(state_manager, accumulate_host)
            .await?
            .map(|metadata| (metadata.balance, metadata.supervisor_balance));
        assert_eq!(balances, Some((107, 205)));
        Ok(())
    }
}

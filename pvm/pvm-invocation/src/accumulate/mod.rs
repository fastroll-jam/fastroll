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
use std::{
    collections::{BTreeSet, HashSet},
    marker::PhantomData,
    sync::Arc,
};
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
    /// **`w`**: Services modified by a single-service accumulation
    pub modified_service_ids: BTreeSet<ServiceId>,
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
            modified_service_ids: BTreeSet::new(),
            deferred_transfers: Vec::new(),
            yielded_accumulate_hash: None,
            gas_used: UnsignedGas::default(),
            provided_preimages: HashSet::new(),
            accumulate_host: ServiceId::default(),
        }
    }
}

impl<S: HostStateProvider> AccumulateResult<S> {
    /// Discards the result, except for its gas usage and its provided preimages.
    /// The partial state at the start of the `Δ*` round replaces the posterior partial state.
    ///
    /// Represents the function `N` of the GP.
    fn discard(self, round_start_partial_state: AccumulatePartialState<S>) -> Self {
        Self {
            partial_state: round_start_partial_state,
            gas_used: self.gas_used,
            provided_preimages: self.provided_preimages,
            accumulate_host: self.accumulate_host,
            ..Default::default()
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

        // Receiving a deferred transfer modifies the accumulate host, even if its amount is 0
        let modified_service_ids: BTreeSet<ServiceId> = args
            .inputs
            .has_deferred_transfers()
            .then_some(args.accumulate_host)
            .into_iter()
            .collect();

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
            return Ok(Some(AccumulateResult {
                partial_state,
                modified_service_ids,
                accumulate_host: args.accumulate_host,
                ..Default::default()
            }));
        };

        // The limit covers the whole blob, including its metadata
        let code_len = service_code.len();
        if code_len > MAX_SERVICE_CODE_SIZE {
            tracing::warn!("Accumulate service code exceeds maximum allowed.");
            // Early exit; propagate partial state mutations (e.g., received transfers amount)
            return Ok(Some(AccumulateResult {
                partial_state,
                modified_service_ids,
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
            modified_service_ids,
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
                    modified_service_ids: x.modified_service_ids,
                    deferred_transfers: x.deferred_transfers,
                    yielded_accumulate_hash: accumulate_result_hash,
                    gas_used: result.gas_used,
                    accumulate_host: x.accumulate_host,
                    provided_preimages: x.provided_preimages,
                }))
            }
            PVMInvocationOutput::OutputUnavailable => Ok(Some(AccumulateResult {
                partial_state: x.partial_state,
                modified_service_ids: x.modified_service_ids,
                deferred_transfers: x.deferred_transfers,
                yielded_accumulate_hash: x.yielded_accumulate_hash,
                gas_used: result.gas_used,
                accumulate_host: x.accumulate_host,
                provided_preimages: x.provided_preimages,
            })),
            PVMInvocationOutput::OutOfGas(_) | PVMInvocationOutput::Panic(_) => {
                Ok(Some(AccumulateResult {
                    partial_state: y.partial_state,
                    modified_service_ids: y.modified_service_ids,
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
    use crate::test_utils::{
        accumulate_program_yielding_hash, add_code_preimage, trap_program_filled_with_metadata,
    };
    use fr_pvm_types::invoke_args::AccumulateInputs;
    use fr_state::{
        test_utils::init_db_and_manager,
        types::{AccountMetadata, EpochEntropy},
    };
    use std::error::Error;

    const NO_CODE_SERVICE: ServiceId = 1;
    const PANICKING_SERVICE: ServiceId = 2;
    const OVERSIZED_CODE_SERVICE: ServiceId = 3;
    const YIELDING_SERVICE: ServiceId = 4;
    const MAX_SIZE_CODE_SERVICE: ServiceId = 5;

    /// Creates a state manager with a service without code, one whose code panics, and three whose code halts and yields a hash.
    /// The code that yields is 100 octets for `YIELDING_SERVICE`, `W_C` for `MAX_SIZE_CODE_SERVICE` and `W_C + 1` for `OVERSIZED_CODE_SERVICE`, metadata included.
    /// Each has a regular balance of 100 and a supervisor balance of 200.
    async fn state_manager_with_services(
        temp_dir: &tempfile::TempDir,
    ) -> Result<Arc<StateManager>, Box<dyn Error>> {
        let (_header_db, state_manager) = init_db_and_manager(temp_dir.path().join("db"));
        state_manager
            .add_epoch_entropy(EpochEntropy::default())
            .await?;
        for (service_id, code) in [
            (NO_CODE_SERVICE, None),
            (
                PANICKING_SERVICE,
                Some(trap_program_filled_with_metadata(100)?),
            ),
            (
                OVERSIZED_CODE_SERVICE,
                Some(accumulate_program_yielding_hash(MAX_SERVICE_CODE_SIZE + 1)?),
            ),
            (
                YIELDING_SERVICE,
                Some(accumulate_program_yielding_hash(100)?),
            ),
            (
                MAX_SIZE_CODE_SERVICE,
                Some(accumulate_program_yielding_hash(MAX_SERVICE_CODE_SIZE)?),
            ),
        ] {
            let code_hash = match code {
                Some(code) => add_code_preimage(&state_manager, service_id, code).await?,
                None => Hash32::default(),
            };
            state_manager
                .add_account_metadata(
                    service_id,
                    AccountMetadata {
                        code_hash,
                        balance: 100,
                        supervisor_balance: 200,
                        ..Default::default()
                    },
                )
                .await?;
        }
        Ok(Arc::new(state_manager))
    }

    /// Accumulates `accumulate_host` with deferred transfers, each given as the balance it credits and its amount.
    async fn accumulate_transfers(
        state_manager: Arc<StateManager>,
        accumulate_host: ServiceId,
        transfers: &[(AccountBalance, Balance)],
    ) -> Result<AccumulateResult<StateManager>, Box<dyn Error>> {
        let deferred_transfers = transfers
            .iter()
            .map(|&(account_balance, amount)| DeferredTransfer {
                from: 9,
                to: accumulate_host,
                credits_supervisor_balance: account_balance == AccountBalance::Supervisor,
                amount,
                memo: Default::default(),
                gas_limit: 0,
            })
            .collect();
        AccumulateInvocation::<StateManager>::accumulate(
            state_manager,
            AccumulatePartialState::default(),
            &AccumulateInvokeArgs {
                accumulate_host,
                gas_limit: 1_000,
                inputs: AccumulateInputs::new(deferred_transfers, vec![]),
                ..Default::default()
            },
        )
        .await?
        .ok_or("The accumulate host should exist".into())
    }

    #[tokio::test]
    async fn test_accumulate_receives_deferred_transfers() -> Result<(), Box<dyn Error>> {
        let temp_dir = tempfile::tempdir()?;
        let state_manager = state_manager_with_services(&temp_dir).await?;

        // The received amounts and `w` hold without code to run, after a panic, and after a regular halt
        for accumulate_host in [
            NO_CODE_SERVICE,
            PANICKING_SERVICE,
            OVERSIZED_CODE_SERVICE,
            YIELDING_SERVICE,
        ] {
            for (transfers, expected_balances, is_modified) in [
                (vec![], (100, 200), false),
                (vec![(AccountBalance::Regular, 0)], (100, 200), true),
                (
                    vec![
                        (AccountBalance::Regular, 3),
                        (AccountBalance::Supervisor, 5),
                        (AccountBalance::Regular, 4),
                    ],
                    (107, 205),
                    true,
                ),
            ] {
                let mut result =
                    accumulate_transfers(state_manager.clone(), accumulate_host, &transfers)
                        .await?;

                let balances = result
                    .partial_state
                    .accounts_sandbox
                    .get_account_metadata(state_manager.clone(), accumulate_host)
                    .await?
                    .map(|metadata| (metadata.balance, metadata.supervisor_balance));
                assert_eq!(balances, Some(expected_balances));
                assert_eq!(
                    result.modified_service_ids,
                    BTreeSet::from_iter(is_modified.then_some(accumulate_host))
                );
                assert_eq!(
                    result.yielded_accumulate_hash.is_some(),
                    accumulate_host == YIELDING_SERVICE
                );
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_accumulate_limits_service_code_size_including_metadata(
    ) -> Result<(), Box<dyn Error>> {
        let temp_dir = tempfile::tempdir()?;
        let state_manager = state_manager_with_services(&temp_dir).await?;

        // Both programs halt and yield a hash, but the metadata makes the code of `OVERSIZED_CODE_SERVICE` one octet longer than `W_C`
        for (accumulate_host, runs_code) in [
            (MAX_SIZE_CODE_SERVICE, true),
            (OVERSIZED_CODE_SERVICE, false),
        ] {
            let result = accumulate_transfers(state_manager.clone(), accumulate_host, &[]).await?;

            assert_eq!(
                result.yielded_accumulate_hash.is_some(),
                runs_code,
                "service {accumulate_host}"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;

use crate::{
    context::{partial_state::AccountBalance, InvocationContext, NewAccountFields},
    error::HostCallError,
    get_accumulate_x, get_mut_accumulate_y,
    host_functions::{
        host_function_gas_costs::*, read_reg_as_service_id_or_caller, resolve_service_to_mutate,
        HostCallResult, HostCallReturnCode,
    },
    macros::*,
};
use fr_codec::prelude::*;
use fr_common::{
    is_validator_set_size, AuthHash, Balance, Hash32, Octets, ServiceId, TimeslotIndex,
    UnsignedGas, AUTH_QUEUE_SIZE, CORE_COUNT, HASH_SIZE, MAX_PREIMAGE_LENGTH,
    MIN_PUBLIC_SERVICE_ID, PREIMAGE_EXPIRATION_PERIOD, PUBLIC_KEY_SIZE, TRANSFER_MEMO_SIZE,
};
use fr_crypto::{
    hash,
    types::{ValidatorKey, ValidatorKeySet, ValidatorKeys},
    Blake2b256,
};
use fr_pvm_core::state::{
    state_change::HostCallVMStateChange,
    vm_state::{RegIndex, VMState},
};
use fr_pvm_types::{
    common::{MemAddress, RegValue},
    invoke_args::{DeferredTransfer, TransferMemo},
    invoke_results::AccumulationOutputHash,
};
use fr_state::{
    provider::HostStateProvider,
    state_utils::get_account_lookups_state_key,
    types::{
        AccountLookupsEntry, AccountLookupsEntryExt, AccountMetadata, AccountStorageUsageDelta,
        CoreAuthQueue, StagingSet, Timeslot,
    },
};
use std::{collections::BTreeMap, marker::PhantomData, sync::Arc};

/// The `BLESS` register value that keeps the current privileged service, assign services or always-accumulate services.
const BLESS_KEEP_CURRENT: RegValue = RegValue::MAX;

/// The `BLESS` assign service entry that keeps the current assign service of its core.
const BLESS_KEEP_CURRENT_ASSIGN_SERVICE: ServiceId = ServiceId::MAX;

/// Octets of the parameters that `NEW` reads from the memory, which are the code hash, code length, two gas limits and gratis storage offset.
const NEW_ACCOUNT_PARAMS_SIZE: usize = HASH_SIZE + 4 + 8 + 8 + 8;

pub struct AccumulateHostFunction<S> {
    _phantom: PhantomData<S>,
}
impl<S: HostStateProvider> AccumulateHostFunction<S> {
    /// Assigns new privileged services: manager (M), assign (A), designate (V), registrar (R) and
    /// always-accumulates (Z) to the accumulate context partial state.
    /// The manager service of the current partial state may change all of them.
    /// Any other service may only hand over the assign, designate or registrar roles it holds, and returns HUH otherwise.
    /// A register of `2^64 − 1` or an assign service entry of `2^32 − 1` keeps the current value.
    /// An always-accumulate list read from memory with a repeated service id returns HUH.
    pub fn host_bless(
        vm: &VMState,
        context: &mut InvocationContext<S>,
    ) -> Result<HostCallResult, HostCallError> {
        tracing::debug!("Hostcall invoked: BLESS");
        let gas = BLESS_BASE_GAS.saturating_add(BLESS_GAS_PER_ITEM.saturating_mul(vm.read_reg(12)));
        check_out_of_gas!(vm.gas_counter, gas);
        let x = get_mut_accumulate_x!(context);
        let current_manager = x.partial_state.manager_service;
        let current_assign_services = x.partial_state.assign_services.current();
        let current_designate = x.partial_state.designate_service.current();
        let current_registrar = x.partial_state.registrar_service.current();

        // --- Read from Memory (Err: Panic)

        // Read assign services from the memory
        let assign_services = if vm.read_reg(8) == BLESS_KEEP_CURRENT {
            current_assign_services.clone()
        } else {
            let Ok(assign_offset) = vm.read_reg_as_mem_address(8) else {
                host_call_panic!(gas)
            };
            if !vm
                .memory
                .is_address_range_readable(assign_offset, 4 * CORE_COUNT)
            {
                host_call_panic!(gas)
            }
            let Ok(assign_services_data) = vm.memory.read_bytes(assign_offset, 4 * CORE_COUNT)
            else {
                host_call_panic!(gas)
            };
            let mut assign_services = current_assign_services.clone();
            for (assign_service, assign_service_data) in assign_services
                .iter_mut()
                .zip(assign_services_data.as_chunks::<4>().0)
            {
                let new_assign_service = ServiceId::decode_fixed(&mut &assign_service_data[..], 4)?;
                if new_assign_service != BLESS_KEEP_CURRENT_ASSIGN_SERVICE {
                    *assign_service = new_assign_service;
                }
            }
            assign_services
        };

        // Read always-accumulate services from the memory
        let (always_accumulate_services, has_repeated_always_accumulate_service) =
            if vm.read_reg(11) == BLESS_KEEP_CURRENT {
                (x.partial_state.always_accumulate_services.clone(), false)
            } else {
                let Ok(always_accumulate_offset) = vm.read_reg_as_mem_address(11) else {
                    host_call_panic!(gas)
                };
                let Ok(always_accumulates_count) = vm.read_reg_as_usize(12) else {
                    host_call_panic!(gas)
                };
                let Some(always_accumulate_len) = always_accumulates_count.checked_mul(12) else {
                    host_call_panic!(gas)
                };
                if !vm
                    .memory
                    .is_address_range_readable(always_accumulate_offset, always_accumulate_len)
                {
                    host_call_panic!(gas)
                }
                let Ok(always_accumulate_services_data) = vm
                    .memory
                    .read_bytes(always_accumulate_offset, always_accumulate_len)
                else {
                    host_call_panic!(gas)
                };
                let mut always_accumulate_services = BTreeMap::new();
                for always_accumulate_service_data in
                    always_accumulate_services_data.as_chunks::<12>().0
                {
                    let address =
                        ServiceId::decode_fixed(&mut &always_accumulate_service_data[..4], 4)?;
                    let basic_gas =
                        UnsignedGas::decode_fixed(&mut &always_accumulate_service_data[4..], 8)?;
                    always_accumulate_services.insert(address, basic_gas);
                }
                // A repeated service id overwrites its earlier entry, so the map holds fewer entries
                let has_repeated_service =
                    always_accumulate_services.len() != always_accumulates_count;
                (always_accumulate_services, has_repeated_service)
            };

        // --- Check Privilege (Err: HUH)

        let resolve_keep_current = |reg_index: usize, current_service: ServiceId| -> RegValue {
            match vm.read_reg(reg_index) {
                BLESS_KEEP_CURRENT => current_service as RegValue,
                reg_value => reg_value,
            }
        };
        let manager = resolve_keep_current(7, current_manager);
        let designate = resolve_keep_current(9, current_designate);
        let registrar = resolve_keep_current(10, current_registrar);

        // Checks against `(x_e)_m`, which a previous `BLESS` of this invocation may have changed
        let is_manager = x.accumulate_host == current_manager;
        // A service other than the manager may change only the assign, designate and registrar roles it holds
        let changes_only_held_roles = manager == current_manager as RegValue
            && assign_services
                .iter()
                .zip(current_assign_services.iter())
                .all(|(assign_service, current_assign_service)| {
                    assign_service == current_assign_service
                        || x.accumulate_host == *current_assign_service
                })
            && (designate == current_designate as RegValue
                || x.accumulate_host == current_designate)
            && (registrar == current_registrar as RegValue
                || x.accumulate_host == current_registrar)
            && always_accumulate_services == x.partial_state.always_accumulate_services;
        if (!is_manager && !changes_only_held_roles) || has_repeated_always_accumulate_service {
            continue_huh!(gas)
        }

        // --- Check New Privileges (Err: WHO)

        let Ok(manager) = ServiceId::try_from(manager) else {
            continue_who!(gas)
        };
        let Ok(designate) = ServiceId::try_from(designate) else {
            continue_who!(gas)
        };
        let Ok(registrar) = ServiceId::try_from(registrar) else {
            continue_who!(gas)
        };

        // --- OK

        tracing::debug!(
            "BLESS manager={manager} assigns={:?} designate={designate} registrar={registrar} always_accumulates={:?}",
            assign_services.as_slice(),
            always_accumulate_services.keys()
        );
        if is_manager {
            x.assign_new_privileged_services(
                manager,
                assign_services,
                designate,
                registrar,
                always_accumulate_services,
            );
        } else {
            x.hand_over_held_privileged_services(&assign_services, designate, registrar);
        }
        continue_ok!(gas)
    }

    /// Assigns `MAX_AUTH_QUEUE_SIZE` new authorizers to the `AuthQueue` of the specified core
    /// in the accumulate context partial state.
    pub fn host_assign(
        vm: &VMState,
        context: &mut InvocationContext<S>,
    ) -> Result<HostCallResult, HostCallError> {
        tracing::debug!("Hostcall invoked: ASSIGN");
        let gas = ASSIGN_GAS;
        check_out_of_gas!(vm.gas_counter, gas);
        let x = get_mut_accumulate_x!(context);

        // --- Read from Memory (Err: Panic)

        let Ok(queue_offset) = vm.read_reg_as_mem_address(8) else {
            host_call_panic!(gas)
        };

        if !vm
            .memory
            .is_address_range_readable(queue_offset, HASH_SIZE * AUTH_QUEUE_SIZE)
        {
            host_call_panic!(gas)
        }

        let mut new_core_auth_queue = CoreAuthQueue::default();
        for i in 0..AUTH_QUEUE_SIZE {
            let Ok(authorizer) = vm
                .memory
                .read_bytes(queue_offset + (HASH_SIZE * i) as MemAddress, HASH_SIZE)
            else {
                host_call_panic!(gas)
            };
            new_core_auth_queue[i] = AuthHash::decode(&mut authorizer.as_slice())?;
        }

        // --- Check Core Index (Err: CORE)

        let Ok(core_index) = vm.read_reg_as_usize(7) else {
            continue_core!(gas)
        };
        if core_index >= CORE_COUNT {
            continue_core!(gas)
        }

        // --- Check Privilege (Err: HUH)

        // Only the privileged assign service of the core is allowed to invoke this host call
        if x.accumulate_host != x.partial_state.assign_services.current_of_core(core_index) {
            continue_huh!(gas)
        }

        // --- Check New Privilege (Err: WHO)

        let Ok(core_assign_service) = vm.read_reg_as_service_id(9) else {
            continue_who!(gas)
        };

        // --- OK

        x.assign_core_auth_queue(core_index, new_core_auth_queue);
        x.assign_new_core_assign_service(core_index, core_assign_service);
        tracing::debug!("ASSIGN core={core_index} new_assigner={core_assign_service}",);
        continue_ok!(gas)
    }

    /// Designates `z` validator keys read from memory as the new `StagingSet` in the accumulate context partial state.
    /// Panics when the `336z` octets from `o` are not readable.
    /// Then returns HUH when `z ∉ 𝕍` or when the accumulate host is not the designate service.
    pub fn host_designate(
        vm: &VMState,
        context: &mut InvocationContext<S>,
    ) -> Result<HostCallResult, HostCallError> {
        tracing::debug!("Hostcall invoked: DESIGNATE");
        let gas = DESIGNATE_BASE_GAS
            .saturating_add(DESIGNATE_GAS_PER_VALIDATOR.saturating_mul(vm.read_reg(8)));
        check_out_of_gas!(vm.gas_counter, gas);
        let x = get_mut_accumulate_x!(context);

        // --- Check Memory Read Access (Err: Panic)

        let Ok(validator_count) = vm.read_reg_as_usize(8) else {
            host_call_panic!(gas)
        };
        let Some(validator_keys_size) = validator_count.checked_mul(PUBLIC_KEY_SIZE) else {
            host_call_panic!(gas)
        };
        let validator_keys_offset = match vm.read_reg_as_mem_address(7) {
            Ok(offset) => offset,
            // The empty range of `z = 0` is readable at any offset, and `z = 0` returns HUH below
            Err(_) if validator_keys_size == 0 => 0,
            Err(_) => host_call_panic!(gas),
        };
        if !vm
            .memory
            .is_address_range_readable(validator_keys_offset, validator_keys_size)
        {
            host_call_panic!(gas)
        }

        // --- Check Validator Count (Err: HUH)

        if !is_validator_set_size(validator_count) {
            continue_huh!(gas)
        }

        // --- Check Privilege (Err: HUH)

        // Only the privileged designate service is allowed to invoke this host call
        if x.accumulate_host != x.partial_state.designate_service.current() {
            continue_huh!(gas)
        }

        // --- OK

        let validator_keys_octets = vm
            .memory
            .read_bytes(validator_keys_offset, validator_keys_size)?;
        let new_validator_keys = validator_keys_octets
            .as_chunks::<PUBLIC_KEY_SIZE>()
            .0
            .iter()
            .map(|validator_key| ValidatorKey::decode(&mut validator_key.as_slice()))
            .collect::<Result<Vec<_>, _>>()?;
        let new_staging_set = StagingSet(ValidatorKeySet(ValidatorKeys::try_from(
            new_validator_keys,
        )?));
        x.assign_new_staging_set(new_staging_set);
        continue_ok!(gas)
    }

    /// Copies a snapshot of the current accumulate context state into
    /// the checkpoint context of the context pair.
    pub fn host_checkpoint(
        vm: &VMState,
        context: &mut InvocationContext<S>,
    ) -> Result<HostCallResult, HostCallError> {
        tracing::debug!("Hostcall invoked: CHECKPOINT");
        let gas = CHECKPOINT_GAS;
        check_out_of_gas!(vm.gas_counter, gas);
        let x_cloned = get_accumulate_x!(context).clone();
        let y_mut = get_mut_accumulate_y!(context);

        *y_mut = x_cloned; // assign the cloned `x` context to the `y` context

        // `r7` is the remaining gas `ϱ'`
        continue_with_vm_change!(gas: gas, r7: vm.gas_counter as UnsignedGas - gas)
    }

    /// Creates a new service account, with the accumulate host as its parent and supervisor.
    /// Its id is derived from the accumulate host, the current epochal entropy and the block timeslot index, unless the registrar asks for a small id.
    ///
    /// The specified service account pays the threshold balance of the new account.
    /// The balance flags select the balance to debit and the balance of the new account to credit, which also decides who may fund it.
    ///
    /// The code hash, the code length, the two gas limits and the gratis storage offset are read from the memory.
    /// The account storage is empty, and the preimages hold only a request for the code.
    pub async fn host_new(
        vm: &VMState,
        state_provider: Arc<S>,
        context: &mut InvocationContext<S>,
        curr_timeslot_index: TimeslotIndex,
    ) -> Result<HostCallResult, HostCallError> {
        tracing::debug!("Hostcall invoked: NEW");
        let gas = NEW_GAS;
        check_out_of_gas!(vm.gas_counter, gas);
        let x = get_mut_accumulate_x!(context);

        // --- Read from Memory (Err: Panic)

        let Ok(offset) = vm.read_reg_as_mem_address(10) else {
            host_call_panic!(gas)
        };
        if !vm
            .memory
            .is_address_range_readable(offset, NEW_ACCOUNT_PARAMS_SIZE)
        {
            host_call_panic!(gas)
        }
        let Ok(new_account_params) = vm.memory.read_bytes(offset, NEW_ACCOUNT_PARAMS_SIZE) else {
            host_call_panic!(gas)
        };
        let mut new_account_params = new_account_params.as_slice();
        let code_hash = Hash32::decode(&mut new_account_params)?;
        let code_lookup_len = u32::decode_fixed(&mut new_account_params, 4)?;
        let gas_limit_accumulate = UnsignedGas::decode_fixed(&mut new_account_params, 8)?;
        let gas_limit_on_transfer = UnsignedGas::decode_fixed(&mut new_account_params, 8)?;
        let gratis_storage_offset = Balance::decode_fixed(&mut new_account_params, 8)?;

        // --- Check Code Preimage Length (Err: HUH)

        if code_lookup_len > MAX_PREIMAGE_LENGTH {
            continue_huh!(gas)
        }

        // --- Check Funding Service (Err: WHO)

        let Some(funding_service) = read_reg_as_service_id_or_caller(vm, 7, x.accumulate_host)
        else {
            continue_who!(gas)
        };
        let Some(funding_service_supervisor) = x
            .partial_state
            .accounts_sandbox
            .effective_supervisor(state_provider.clone(), funding_service)
            .await?
        else {
            continue_who!(gas)
        };

        // --- Check Balance Flags and Privileges (Err: HUH)

        let Some(balances) = TransferBalances::from_flags(vm.read_reg(9)) else {
            continue_huh!(gas)
        };
        if !balances.may_be_debited_by(
            x.accumulate_host,
            funding_service,
            funding_service_supervisor,
        ) {
            continue_huh!(gas)
        }
        // Only the privileged manager service can create new accounts with gratis storage
        if gratis_storage_offset != 0 && x.accumulate_host != x.partial_state.manager_service {
            continue_huh!(gas)
        }

        // --- Check Funding Service Balance (Err: CASH)

        let new_account_threshold_balance =
            AccountMetadata::get_initial_threshold_balance(code_lookup_len, gratis_storage_offset);
        let funding_service_metadata = x
            .partial_state
            .accounts_sandbox
            .get_account_metadata(state_provider.clone(), funding_service)
            .await?
            .ok_or(HostCallError::AccountNotFound(funding_service))?; // unreachable (the service exists)
        if !can_debit(
            funding_service_metadata,
            balances.debited,
            new_account_threshold_balance,
            new_account_threshold_balance,
        ) {
            continue_cash!(gas)
        }

        // --- Check Small Service ID Validity (Err: FULL)

        // Not used if this value is larger than `MIN_PUBLIC_SERVICE_ID`
        let new_small_service_id = vm.read_reg_as_service_id(8).unwrap_or(ServiceId::MAX);
        let accumulate_host_is_registrar =
            x.accumulate_host == x.partial_state.registrar_service.current();
        let has_small_service_id =
            new_small_service_id < MIN_PUBLIC_SERVICE_ID && accumulate_host_is_registrar;
        let new_small_service_id_already_taken = x
            .partial_state
            .accounts_sandbox
            .account_exists_active(state_provider.clone(), new_small_service_id)
            .await?;

        if has_small_service_id && new_small_service_id_already_taken {
            continue_full!(gas)
        }

        // --- OK

        x.partial_state
            .subtract_account_balance(
                state_provider.clone(),
                funding_service,
                balances.debited,
                new_account_threshold_balance,
            )
            .await?;
        x.modified_service_ids.insert(funding_service);

        let (balance, supervisor_balance) = match balances.credited {
            AccountBalance::Regular => (new_account_threshold_balance, 0),
            AccountBalance::Supervisor => (0, new_account_threshold_balance),
        };
        let accumulate_host_created_at = x
            .get_accumulator_metadata(state_provider.clone())
            .await?
            .created_at;
        let new_account_fields = NewAccountFields {
            code_hash: code_hash.clone(),
            supervisor_service_id: x.accumulate_host,
            supervisor_created_at: accumulate_host_created_at,
            balance,
            supervisor_balance,
            gas_limit_accumulate,
            gas_limit_on_transfer,
            code_lookups_key: (code_hash, code_lookup_len),
            gratis_storage_offset,
            created_at: curr_timeslot_index,
            last_accumulate_at: 0,
            parent_service_id: x.accumulate_host,
        };

        // Add a new account to the partial state
        let new_service_id = if has_small_service_id {
            // Taking small service ids doesn't require rotating the next new service id
            x.add_new_special_account(
                state_provider.clone(),
                new_account_fields,
                new_small_service_id,
            )
            .await?
        } else {
            let new_service_id = x
                .add_new_regular_account(state_provider.clone(), new_account_fields)
                .await?;

            // Update the next new service account index in the partial state
            x.rotate_new_account_id(state_provider).await?;
            new_service_id
        };

        tracing::debug!(
            "NEW service_id={new_service_id} parent={} funded_by={funding_service} ({:?} balance)",
            x.accumulate_host,
            balances.debited,
        );
        continue_with_vm_change!(gas: gas,r7: new_service_id)
    }

    /// Upgrades three metadata fields of the specified service account, the code hash and the gas limits for accumulate & on-transfer.
    /// Only the service itself and its effective supervisor may upgrade it.
    pub async fn host_upgrade(
        vm: &VMState,
        state_provider: Arc<S>,
        context: &mut InvocationContext<S>,
    ) -> Result<HostCallResult, HostCallError> {
        tracing::debug!("Hostcall invoked: UPGRADE");
        let gas = UPGRADE_GAS;
        check_out_of_gas!(vm.gas_counter, gas);
        let x = get_mut_accumulate_x!(context);

        // --- Read from Memory (Err: Panic)

        let Ok(offset) = vm.read_reg_as_mem_address(8) else {
            host_call_panic!(gas)
        };
        if !vm.memory.is_address_range_readable(offset, HASH_SIZE) {
            host_call_panic!(gas)
        }
        let Ok(code_hash_octets) = vm.memory.read_bytes(offset, HASH_SIZE) else {
            host_call_panic!(gas)
        };

        // --- Check Service and Privilege (Err: WHO & HUH)

        let service_id = match resolve_service_to_mutate(vm, 7, x, state_provider.clone()).await? {
            Ok(service_id) => service_id,
            Err(return_code) => continue_with_code!(return_code, gas),
        };

        // --- OK

        let gas_limit_g = vm.read_reg(9);
        let gas_limit_m = vm.read_reg(10);
        let code_hash = Hash32::decode(&mut code_hash_octets.as_slice())?;

        x.upgrade_account(
            state_provider,
            service_id,
            code_hash.clone(),
            gas_limit_g,
            gas_limit_m,
        )
        .await?;
        x.modified_service_ids.insert(service_id);
        tracing::debug!(
            "UPGRADE s={service_id} code_hash={code_hash} g={gas_limit_g} m={gas_limit_m}"
        );
        continue_ok!(gas)
    }

    /// Transfers tokens from a source service account to a destination service account.
    /// The balance flags select the balance to debit and the balance to credit, which also decides who may transfer.
    ///
    /// A transfer with a memo is deferred, and the destination accumulates it in a later round.
    /// A transfer without a memo (`o = 0`) is immediate, which needs the rights on both services.
    pub async fn host_transfer(
        vm: &VMState,
        state_provider: Arc<S>,
        context: &mut InvocationContext<S>,
    ) -> Result<HostCallResult, HostCallError> {
        tracing::debug!("Hostcall invoked: TRANSFER");
        let x = get_mut_accumulate_x!(context);

        // --- Check Base Gas Charge (Err: OOG)

        let gas = TRANSFER_BASE_GAS;
        check_out_of_gas!(vm.gas_counter, gas);
        let amount = vm.read_reg(10);
        let transfer_gas_limit = vm.read_reg(11);

        // --- Read from Memory (Err: Panic)

        let memo = if vm.read_reg(12) == 0 {
            None
        } else {
            let Ok(offset) = vm.read_reg_as_mem_address(12) else {
                host_call_panic!(gas)
            };
            if !vm
                .memory
                .is_address_range_readable(offset, TRANSFER_MEMO_SIZE)
            {
                host_call_panic!(gas)
            }
            let Ok(memo_encoded) = vm.memory.read_bytes(offset, TRANSFER_MEMO_SIZE) else {
                host_call_panic!(gas)
            };
            Some(TransferMemo::decode(&mut memo_encoded.as_slice())?)
        };
        let is_immediate = memo.is_none();

        // --- Check Source and Destination Services (Err: WHO)

        let accounts_sandbox = &mut x.partial_state.accounts_sandbox;
        let Some(source) = read_reg_as_service_id_or_caller(vm, 7, x.accumulate_host) else {
            continue_who!(gas)
        };
        let Some(destination) = read_reg_as_service_id_or_caller(vm, 8, x.accumulate_host) else {
            continue_who!(gas)
        };
        let Some(source_supervisor) = accounts_sandbox
            .effective_supervisor(state_provider.clone(), source)
            .await?
        else {
            continue_who!(gas)
        };
        let Some(destination_supervisor) = accounts_sandbox
            .effective_supervisor(state_provider.clone(), destination)
            .await?
        else {
            continue_who!(gas)
        };

        // --- Check Balance Flags and Privileges (Err: HUH)

        let Some(balances) = TransferBalances::from_flags(vm.read_reg(9)) else {
            continue_huh!(gas)
        };
        if !balances.may_be_debited_by(x.accumulate_host, source, source_supervisor) {
            continue_huh!(gas)
        }
        if is_immediate {
            let is_within_one_balance =
                source == destination && balances.debited == balances.credited;
            if ![destination, destination_supervisor].contains(&x.accumulate_host)
                || is_within_one_balance
            {
                continue_huh!(gas)
            }
        }

        // --- Check Transfer Gas Limit (Err: LOW)

        let destination_metadata = accounts_sandbox
            .get_account_metadata(state_provider.clone(), destination)
            .await?
            .ok_or(HostCallError::AccountNotFound(destination))?; // unreachable (the service exists)
        if !is_immediate && transfer_gas_limit < destination_metadata.gas_limit_on_transfer {
            continue_low!(gas)
        }

        // --- Check Source Balance (Err: CASH)

        let source_metadata = accounts_sandbox
            .get_account_metadata(state_provider.clone(), source)
            .await?
            .ok_or(HostCallError::AccountNotFound(source))?; // unreachable (the service exists)
                                                             // An immediate transfer between the balances of one service keeps their sum
        let footprint_backing_loss = if is_immediate && source == destination {
            0
        } else {
            amount
        };
        if !can_debit(
            source_metadata,
            balances.debited,
            amount,
            footprint_backing_loss,
        ) {
            continue_cash!(gas)
        }

        // --- OK

        // A successful deferred transfer also charges its gas limit `l`
        let successful_transfer_gas = if is_immediate {
            gas
        } else {
            gas.saturating_add(transfer_gas_limit)
        };
        check_out_of_gas!(vm.gas_counter, successful_transfer_gas);

        x.partial_state
            .subtract_account_balance(state_provider.clone(), source, balances.debited, amount)
            .await?;
        x.modified_service_ids.insert(source);
        match memo {
            Some(memo) => x.add_deferred_transfer(DeferredTransfer {
                from: source,
                to: destination,
                credits_supervisor_balance: balances.credited == AccountBalance::Supervisor,
                amount,
                memo,
                gas_limit: transfer_gas_limit,
            }),
            None => {
                x.partial_state
                    .saturating_add_account_balance(
                        state_provider,
                        destination,
                        balances.credited,
                        amount,
                    )
                    .await?;
                x.modified_service_ids.insert(destination);
            }
        }
        tracing::debug!(
            "TRANSFER from={source} ({:?} balance) to={destination} ({:?} balance) amount={amount} immediate={is_immediate}",
            balances.debited,
            balances.credited,
        );
        continue_ok!(successful_transfer_gas)
    }

    /// Completely removes a service account without items from the global state, and pays both of its balances out to the accumulate host.
    /// Only the effective supervisor may eject a service other than itself, and not at the timeslot of its creation.
    pub async fn host_eject(
        vm: &VMState,
        state_provider: Arc<S>,
        context: &mut InvocationContext<S>,
        curr_timeslot_index: TimeslotIndex,
    ) -> Result<HostCallResult, HostCallError> {
        tracing::debug!("Hostcall invoked: EJECT");
        let gas = EJECT_GAS;
        check_out_of_gas!(vm.gas_counter, gas);
        let x = get_mut_accumulate_x!(context);
        let accounts_sandbox = &mut x.partial_state.accounts_sandbox;

        // --- Check Service (Err: WHO)

        let Ok(ejected_service) = vm.read_reg_as_service_id(7) else {
            continue_who!(gas)
        };
        let Some(effective_supervisor) = accounts_sandbox
            .effective_supervisor(state_provider.clone(), ejected_service)
            .await?
        else {
            continue_who!(gas)
        };

        // --- Check Privilege and Ejectability (Err: HUH)

        let ejected_metadata = accounts_sandbox
            .get_account_metadata(state_provider.clone(), ejected_service)
            .await?
            .cloned()
            .ok_or(HostCallError::AccountNotFound(ejected_service))?; // unreachable (the service exists)
        if ejected_service == x.accumulate_host
            || x.accumulate_host != effective_supervisor
            || ejected_metadata.created_at == curr_timeslot_index
            || ejected_metadata.items_footprint != 0
        {
            continue_huh!(gas)
        }

        // --- OK

        accounts_sandbox
            .eject_account(state_provider.clone(), ejected_service)
            .await?;
        for amount in [
            ejected_metadata.balance,
            ejected_metadata.supervisor_balance,
        ] {
            x.partial_state
                .saturating_add_account_balance(
                    state_provider.clone(),
                    x.accumulate_host,
                    AccountBalance::Regular,
                    amount,
                )
                .await?;
        }
        x.modified_service_ids
            .extend([ejected_service, x.accumulate_host]);
        tracing::debug!(
            "EJECT eject_s={ejected_service} accumulate_s={}",
            x.accumulate_host
        );
        continue_ok!(gas)
    }

    /// Queries the lookups storage's timeslot scopes of the specified service account to determine the availability of a preimage entry.
    pub async fn host_query(
        vm: &VMState,
        state_provider: Arc<S>,
        context: &mut InvocationContext<S>,
    ) -> Result<HostCallResult, HostCallError> {
        tracing::debug!("Hostcall invoked: QUERY");
        let gas = QUERY_GAS;
        check_out_of_gas!(vm.gas_counter, gas);
        let x = get_mut_accumulate_x!(context);

        // --- Check Preimage Length (Err: HUH)

        // A length of `2^32 − 2` or more gives `HUH` even when the hash is unreadable.
        let Some(preimage_size) = read_reg_as_preimage_length(vm, 9) else {
            continue_huh!(gas)
        };

        // --- Read from Memory (Err: Panic)

        let Ok(offset) = vm.read_reg_as_mem_address(8) else {
            host_call_panic!(gas)
        };
        if !vm.memory.is_address_range_readable(offset, HASH_SIZE) {
            host_call_panic!(gas)
        }
        let Ok(preimage_hash_octets) = vm.memory.read_bytes(offset, HASH_SIZE) else {
            host_call_panic!(gas)
        };
        let preimage_hash = Hash32::decode(&mut preimage_hash_octets.as_slice())?;

        // --- Check Service (Err: WHO)

        let Some(service_id) = read_reg_as_service_id_or_caller(vm, 7, x.accumulate_host) else {
            continue_who!(gas)
        };
        if !x
            .partial_state
            .accounts_sandbox
            .account_exists_active(state_provider.clone(), service_id)
            .await?
        {
            continue_who!(gas)
        }

        // --- Check Preimage Lookups Manifest Entry (Err: NONE)

        let lookups_key = (preimage_hash, preimage_size);
        let Some(entry) = x
            .partial_state
            .accounts_sandbox
            .get_account_lookups_entry(state_provider, service_id, &lookups_key)
            .await?
        else {
            return continue_with_vm_change!(gas: gas, r7: HostCallReturnCode::NONE, r8: 0);
        };

        // --- OK

        // for debugging
        let (r7, r8, slots) = match entry.value.len() {
            0 => (0, 0, vec![]),
            1 => {
                let slot_0 = entry.value[0].slot();
                (1 + slot_0 as u64 * (1 << 32), 0, vec![slot_0])
            }
            2 => {
                let slot_0 = entry.value[0].slot();
                let slot_1 = entry.value[1].slot();
                (
                    2 + slot_0 as u64 * (1 << 32),
                    slot_1 as u64,
                    vec![slot_0, slot_1],
                )
            }
            3 => {
                let slot_0 = entry.value[0].slot();
                let slot_1 = entry.value[1].slot();
                let slot_2 = entry.value[2].slot();
                (
                    3 + slot_0 as u64 * (1 << 32),
                    slot_1 as u64 + slot_2 as u64 * (1 << 32),
                    vec![slot_0, slot_1, slot_2],
                )
            }
            _ => panic!("Should not have more than 3 timeslot values"),
        };
        tracing::debug!(
            "QUERY s={service_id} key=({}, {}) state_key={} slots={slots:?}",
            lookups_key.0,
            lookups_key.1,
            get_account_lookups_state_key(service_id, &lookups_key)?,
        );
        continue_with_vm_change!(gas: gas,r7: r7, r8: r8)
    }

    /// Requests a preimage for the specified service account, by adding an empty lookups entry.
    /// A request that is currently unavailable (`[x, y]`) becomes available again from the current timeslot instead, which is appended to its timeslot vector.
    /// Only the service itself and its effective supervisor may solicit for it.
    pub async fn host_solicit(
        vm: &VMState,
        state_provider: Arc<S>,
        context: &mut InvocationContext<S>,
        curr_timeslot_index: TimeslotIndex,
    ) -> Result<HostCallResult, HostCallError> {
        tracing::debug!("Hostcall invoked: SOLICIT");
        let gas = SOLICIT_GAS;
        check_out_of_gas!(vm.gas_counter, gas);
        let x = get_mut_accumulate_x!(context);

        // --- Check Preimage Length (Err: HUH)

        // A length of `2^32 − 2` or more gives `HUH` even when the hash is unreadable.
        let Some(preimage_size) = read_reg_as_preimage_length(vm, 9) else {
            continue_huh!(gas)
        };

        // --- Read from Memory (Err: Panic)

        let Ok(offset) = vm.read_reg_as_mem_address(8) else {
            host_call_panic!(gas)
        };
        if !vm.memory.is_address_range_readable(offset, HASH_SIZE) {
            host_call_panic!(gas)
        }
        let Ok(lookup_hash_octets) = vm.memory.read_bytes(offset, HASH_SIZE) else {
            host_call_panic!(gas)
        };
        let lookup_hash = Hash32::decode(&mut lookup_hash_octets.as_slice())?;

        // --- Check Service and Privilege (Err: WHO & HUH)

        let service_id = match resolve_service_to_mutate(vm, 7, x, state_provider.clone()).await? {
            Ok(service_id) => service_id,
            Err(return_code) => continue_with_code!(return_code, gas),
        };

        // --- Check Preimage Solicit Status (Err: HUH)

        let lookups_key = (lookup_hash, preimage_size);
        let prev_lookups_entry = x
            .partial_state
            .accounts_sandbox
            .get_account_lookups_entry(state_provider.clone(), service_id, &lookups_key)
            .await?;

        // Insert current timeslot if the entry exists and the timeslot vector length is 2.
        // If the key doesn't exist, insert a new empty Vec<Timeslot> with the key.
        // If the entry's timeslot vector length is not equal to 2, return with result constant `HUH`.
        let new_lookups_entry = match &prev_lookups_entry {
            Some(prev_entry) => {
                if prev_entry.value.len() != 2 {
                    continue_huh!(gas)
                }
                // Add current timeslot to the timeslot vector.
                let mut entry = prev_entry.clone();
                let Ok(_) = entry.value.try_push(Timeslot::new(curr_timeslot_index)) else {
                    continue_huh!(gas)
                };
                entry
            }
            None => AccountLookupsEntryExt::from_entry(
                lookups_key.clone(),
                AccountLookupsEntry::default(),
            ),
        };

        // --- Check Balance (Err: FULL)

        // Footprints remain unchanged if the lookups entry is simply updated by adding a new timeslot.
        let lookups_usage_delta = AccountMetadata::calculate_storage_usage_delta(
            prev_lookups_entry.as_ref(),
            Some(&new_lookups_entry),
        )
        .unwrap_or_default();
        let metadata = x
            .partial_state
            .accounts_sandbox
            .get_account_metadata(state_provider.clone(), service_id)
            .await?
            .ok_or(HostCallError::AccountNotFound(service_id))?; // unreachable (the service exists)

        // A footprint out of range also gives `FULL`
        let Some(simulated_threshold_balance) =
            metadata.simulate_threshold_balance_after_mutation(None, Some(lookups_usage_delta))
        else {
            continue_full!(gas)
        };
        if simulated_threshold_balance > metadata.footprint_backing_balance() {
            continue_full!(gas)
        }

        // --- OK

        // Apply the state change
        x.partial_state
            .accounts_sandbox
            .insert_account_lookups_entry(
                state_provider.clone(),
                service_id,
                lookups_key.clone(),
                new_lookups_entry.clone(),
            )
            .await?;

        // Update storage footprints
        x.partial_state
            .accounts_sandbox
            .update_account_footprints(
                state_provider,
                service_id,
                AccountStorageUsageDelta {
                    lookups_delta: lookups_usage_delta,
                    ..Default::default()
                },
            )
            .await?;
        x.modified_service_ids.insert(service_id);

        tracing::debug!(
            "SOLICIT s={service_id} key=({}, {}) state_key={} post_slots={:?}",
            lookups_key.0,
            lookups_key.1,
            get_account_lookups_state_key(service_id, &lookups_key)?,
            new_lookups_entry.entry.value.as_slice()
        );
        continue_ok!(gas)
    }

    /// Removes a preimage request of the specified service account, or marks the requested preimage as unavailable by updating the timeslot vector of its lookups entry.
    ///
    /// A request that was never provided (`[]`) loses only its lookups entry.
    /// An expired `[x, y]` loses both its lookups and preimages entries.
    /// A `[x]` request, or an expired `[x, y, w]`, is marked unavailable from the current timeslot.
    /// Any other request returns HUH.
    /// Only the service itself and its effective supervisor may forget its preimages.
    pub async fn host_forget(
        vm: &VMState,
        state_provider: Arc<S>,
        context: &mut InvocationContext<S>,
        curr_timeslot_index: TimeslotIndex,
    ) -> Result<HostCallResult, HostCallError> {
        tracing::debug!("Hostcall invoked: FORGET");
        let gas = FORGET_GAS;
        check_out_of_gas!(vm.gas_counter, gas);
        let x = get_mut_accumulate_x!(context);

        // --- Check Preimage Length (Err: HUH)

        // A length of `2^32 − 2` or more gives `HUH` even when the hash is unreadable.
        let Some(preimage_size) = read_reg_as_preimage_length(vm, 9) else {
            continue_huh!(gas)
        };

        // --- Read from Memory (Err: Panic)

        let Ok(offset) = vm.read_reg_as_mem_address(8) else {
            host_call_panic!(gas)
        };
        if !vm.memory.is_address_range_readable(offset, HASH_SIZE) {
            host_call_panic!(gas)
        }
        let Ok(lookup_hash_octets) = vm.memory.read_bytes(offset, HASH_SIZE) else {
            host_call_panic!(gas)
        };
        let lookup_hash = Hash32::decode(&mut lookup_hash_octets.as_slice())?;

        // --- Check Service and Privilege (Err: WHO & HUH)

        let service_id = match resolve_service_to_mutate(vm, 7, x, state_provider.clone()).await? {
            Ok(service_id) => service_id,
            Err(return_code) => continue_with_code!(return_code, gas),
        };

        // --- Check Preimage Status (Err: HUH)

        let lookups_key = (lookup_hash.clone(), preimage_size);
        let lookups_entry = x
            .partial_state
            .accounts_sandbox
            .get_account_lookups_entry(state_provider.clone(), service_id, &lookups_key)
            .await?;

        match lookups_entry {
            None => continue_huh!(gas),
            Some(entry) => {
                let lookups_timeslots = &entry.value;
                match lookups_timeslots.len() {
                    0 => {
                        // Remove the lookups entry only, keeping any preimages entry of the hash
                        x.partial_state
                            .accounts_sandbox
                            .remove_account_lookups_entry(
                                state_provider.clone(),
                                service_id,
                                lookups_key.clone(),
                            )
                            .await?;

                        // Update storage footprints (removed lookups entry)
                        let lookups_usage_delta =
                            AccountMetadata::calculate_storage_usage_delta(Some(&entry), None)
                                .unwrap_or_default();

                        x.partial_state
                            .accounts_sandbox
                            .update_account_footprints(
                                state_provider,
                                service_id,
                                AccountStorageUsageDelta {
                                    lookups_delta: lookups_usage_delta,
                                    ..Default::default()
                                },
                            )
                            .await?;

                        tracing::debug!(
                            "FORGET s={service_id} key=({}, {}) state_key={} prev=[], curr=None",
                            lookups_key.0,
                            lookups_key.1,
                            get_account_lookups_state_key(service_id, &lookups_key)?,
                        );
                        x.modified_service_ids.insert(service_id);
                        continue_ok!(gas)
                    }
                    1 => {
                        // Add current timeslot to the lookups entry timeslot vector
                        let updated_lookups_entry = x
                            .partial_state
                            .accounts_sandbox
                            .push_timeslot_to_account_lookups_entry(
                                state_provider,
                                service_id,
                                lookups_key.clone(),
                                Timeslot::new(curr_timeslot_index),
                            )
                            .await?
                            .ok_or(HostCallError::AccountLookupsEntryNotFound(
                                lookups_key.0.encode_hex(),
                                lookups_key.1,
                            ))?
                            .value
                            .as_slice()
                            .iter()
                            .map(Timeslot::slot)
                            .collect::<Vec<_>>();
                        tracing::debug!(
                            "FORGET s={service_id} key=({}, {}) state_key={} prev={:?}, curr={:?}",
                            lookups_key.0,
                            lookups_key.1,
                            get_account_lookups_state_key(service_id, &lookups_key)?,
                            lookups_timeslots
                                .as_slice()
                                .iter()
                                .map(Timeslot::slot)
                                .collect::<Vec<_>>(),
                            updated_lookups_entry
                        );
                        x.modified_service_ids.insert(service_id);
                        continue_ok!(gas)
                    }
                    len if len == 2 || len == 3 => {
                        let is_expired = lookups_timeslots[1].slot() + PREIMAGE_EXPIRATION_PERIOD
                            < curr_timeslot_index;
                        if is_expired {
                            if len == 2 {
                                // Remove preimage and lookups storage entry
                                x.partial_state
                                    .accounts_sandbox
                                    .remove_account_preimages_entry(
                                        state_provider.clone(),
                                        service_id,
                                        lookup_hash,
                                    )
                                    .await?;
                                x.partial_state
                                    .accounts_sandbox
                                    .remove_account_lookups_entry(
                                        state_provider.clone(),
                                        service_id,
                                        lookups_key.clone(),
                                    )
                                    .await?;

                                // Update storage footprints (removed lookups entry)
                                let lookups_usage_delta =
                                    AccountMetadata::calculate_storage_usage_delta(
                                        Some(&entry),
                                        None,
                                    )
                                    .unwrap_or_default();

                                x.partial_state
                                    .accounts_sandbox
                                    .update_account_footprints(
                                        state_provider,
                                        service_id,
                                        AccountStorageUsageDelta {
                                            lookups_delta: lookups_usage_delta,
                                            ..Default::default()
                                        },
                                    )
                                    .await?;

                                tracing::debug!(
                                    "FORGET s={service_id} key=({}, {}) state_key={} prev={:?}, curr=None",
                                    lookups_key.0,
                                    lookups_key.1,
                                    get_account_lookups_state_key(service_id, &lookups_key)?,
                                    lookups_timeslots
                                        .as_slice()
                                        .iter()
                                        .map(Timeslot::slot)
                                        .collect::<Vec<_>>(),
                                );
                            } else {
                                let prev_last_timeslot = lookups_timeslots.last().cloned().ok_or(
                                    HostCallError::AccountLookupsEntryMalformed(
                                        lookups_key.0.encode_hex(),
                                        lookups_key.1,
                                    ),
                                )?;
                                x.partial_state
                                    .accounts_sandbox
                                    .drain_account_lookups_entry_timeslots(
                                        state_provider.clone(),
                                        service_id,
                                        lookups_key.clone(),
                                    )
                                    .await?;
                                let updated_lookups_entry = x
                                    .partial_state
                                    .accounts_sandbox
                                    .extend_timeslots_to_account_lookups_entry(
                                        state_provider,
                                        service_id,
                                        lookups_key.clone(),
                                        vec![
                                            prev_last_timeslot,
                                            Timeslot::new(curr_timeslot_index),
                                        ],
                                    )
                                    .await?
                                    .ok_or(HostCallError::AccountLookupsEntryNotFound(
                                        lookups_key.0.encode_hex(),
                                        lookups_key.1,
                                    ))?
                                    .value
                                    .as_slice()
                                    .iter()
                                    .map(Timeslot::slot)
                                    .collect::<Vec<_>>();

                                tracing::debug!(
                                    "FORGET s={service_id} key=({}, {}) state_key={} prev={:?}, curr={:?}",
                                    lookups_key.0,
                                    lookups_key.1,
                                    get_account_lookups_state_key(service_id, &lookups_key)?,
                                    lookups_timeslots
                                        .as_slice()
                                        .iter()
                                        .map(Timeslot::slot)
                                        .collect::<Vec<_>>(),
                                    updated_lookups_entry
                                );
                            }
                        } else {
                            // Not expired
                            continue_huh!(gas)
                        }
                        x.modified_service_ids.insert(service_id);
                        continue_ok!(gas)
                    }
                    _ => continue_huh!(gas),
                }
            }
        }
    }

    /// Yields the accumulation result commitment hash to the accumulate context.
    pub async fn host_yield(
        vm: &VMState,
        context: &mut InvocationContext<S>,
    ) -> Result<HostCallResult, HostCallError> {
        tracing::debug!("Hostcall invoked: YIELD");
        let gas = YIELD_GAS;
        check_out_of_gas!(vm.gas_counter, gas);
        let x = get_mut_accumulate_x!(context);

        // --- Read from Memory (Err: Panic)

        let Ok(offset) = vm.read_reg_as_mem_address(7) else {
            host_call_panic!(gas)
        };
        if !vm.memory.is_address_range_readable(offset, HASH_SIZE) {
            host_call_panic!(gas)
        }
        let Ok(commitment_hash_octets) = vm.memory.read_bytes(offset, HASH_SIZE) else {
            host_call_panic!(gas)
        };
        let commitment_hash =
            AccumulationOutputHash::decode(&mut commitment_hash_octets.as_slice())?;

        // --- OK

        x.yielded_accumulate_hash = Some(commitment_hash.clone());
        tracing::debug!("YIELD commitment={commitment_hash}");
        continue_ok!(gas)
    }

    /// Provides preimage data requested by services.
    pub async fn host_provide(
        service_id: ServiceId,
        vm: &VMState,
        state_provider: Arc<S>,
        context: &mut InvocationContext<S>,
    ) -> Result<HostCallResult, HostCallError> {
        tracing::debug!("Hostcall invoked: PROVIDE");
        let gas = PROVIDE_BASE_GAS.saturating_add(memory_sized_gas(
            PROVIDE_GAS_PER_1024_OCTETS,
            vm.read_reg(9),
        ));
        check_out_of_gas!(vm.gas_counter, gas);
        let x = get_mut_accumulate_x!(context);

        // --- Check Preimage Length (Err: HUH)

        // A length of `2^32 − 2` or more gives `HUH` even when the preimage is unreadable.
        let Some(preimage_size) = read_reg_as_preimage_length(vm, 9) else {
            continue_huh!(gas)
        };

        // --- Read from Memory (Err: Panic)

        let Ok(offset) = vm.read_reg_as_mem_address(8) else {
            host_call_panic!(gas)
        };
        if !vm
            .memory
            .is_address_range_readable(offset, preimage_size as usize)
        {
            host_call_panic!(gas)
        }
        let Ok(preimage_data) = vm.memory.read_bytes(offset, preimage_size as usize) else {
            host_call_panic!(gas)
        };

        // --- Check Service Account Exists (Err: WHO)

        let Some(service_id) = read_reg_as_service_id_or_caller(vm, 7, service_id) else {
            continue_who!(gas)
        };

        // Service account not found
        if x.partial_state
            .accounts_sandbox
            .get_account_metadata(state_provider.clone(), service_id)
            .await?
            .is_none()
        {
            continue_who!(gas)
        }

        // --- Check Preimage Solicit Status (Err: HUH)

        // Check current lookups entry
        let lookups_key = (hash::<Blake2b256>(&preimage_data)?, preimage_size);
        let Some(lookups_entry) = x
            .partial_state
            .accounts_sandbox
            .get_account_lookups_entry(state_provider.clone(), service_id, &lookups_key)
            .await?
        else {
            // Preimage not requested
            continue_huh!(gas)
        };
        if lookups_entry.timeslots_length() != 0 {
            // Preimage not requested
            continue_huh!(gas)
        }

        // Check the partial state provided preimages set
        let data_len = preimage_data.len();
        let provided_preimage_entry = (service_id, Octets::from_vec(preimage_data));
        if x.provided_preimages.contains(&provided_preimage_entry) {
            // Preimage already included in the partial state
            continue_huh!(gas)
        }

        // --- OK

        // Insert the preimage entry
        x.provided_preimages.insert(provided_preimage_entry);
        tracing::debug!(
            "PROVIDE s={service_id} key=({}, {}) state_key={} len={data_len}",
            lookups_key.0,
            lookups_key.1,
            get_account_lookups_state_key(x.accumulate_host, &lookups_key)?,
        );
        continue_ok!(gas)
    }

    /// Designates a new supervisor of the specified service account, which may also be the service itself.
    /// Only the effective supervisor of the service may do so.
    pub async fn host_supervisor(
        vm: &VMState,
        state_provider: Arc<S>,
        context: &mut InvocationContext<S>,
    ) -> Result<HostCallResult, HostCallError> {
        tracing::debug!("Hostcall invoked: SUPERVISOR");
        let gas = SUPERVISOR_GAS;
        check_out_of_gas!(vm.gas_counter, gas);
        let x = get_mut_accumulate_x!(context);
        let accounts_sandbox = &mut x.partial_state.accounts_sandbox;

        // --- Check Service and New Supervisor (Err: WHO)

        let Some(service_id) = read_reg_as_service_id_or_caller(vm, 7, x.accumulate_host) else {
            continue_who!(gas)
        };
        let Some(new_supervisor) = read_reg_as_service_id_or_caller(vm, 8, x.accumulate_host)
        else {
            continue_who!(gas)
        };
        let Some(effective_supervisor) = accounts_sandbox
            .effective_supervisor(state_provider.clone(), service_id)
            .await?
        else {
            continue_who!(gas)
        };
        let Some(new_supervisor_metadata) = accounts_sandbox
            .get_account_metadata(state_provider.clone(), new_supervisor)
            .await?
        else {
            continue_who!(gas)
        };
        let new_supervisor_created_at = new_supervisor_metadata.created_at;

        // --- Check Privilege (Err: HUH)

        if x.accumulate_host != effective_supervisor {
            continue_huh!(gas)
        }

        // --- OK

        x.assign_new_supervisor(
            state_provider,
            service_id,
            new_supervisor,
            new_supervisor_created_at,
        )
        .await?;
        x.modified_service_ids.insert(service_id);
        tracing::debug!("SUPERVISOR s={service_id} new_supervisor={new_supervisor}");
        continue_ok!(gas)
    }
}

/// Reads register `index` as a preimage length, or `None` for a length above `MAX_PREIMAGE_LENGTH`.
fn read_reg_as_preimage_length(vm: &VMState, index: RegIndex) -> Option<u32> {
    vm.read_reg_as_u32(index)
        .ok()
        .filter(|&length| length <= MAX_PREIMAGE_LENGTH)
}

/// Balances to debit at the source and to credit at the destination, selected by the balance flags `x` of a host call.
struct TransferBalances {
    debited: AccountBalance,
    credited: AccountBalance,
}

impl TransferBalances {
    /// Decodes the balance flags, where bit 0 debits and bit 1 credits the supervisor balance.
    /// Returns `None` for a value above 3.
    fn from_flags(flags: RegValue) -> Option<Self> {
        let (debited, credited) = match flags {
            0 => (AccountBalance::Regular, AccountBalance::Regular),
            1 => (AccountBalance::Supervisor, AccountBalance::Regular),
            2 => (AccountBalance::Regular, AccountBalance::Supervisor),
            3 => (AccountBalance::Supervisor, AccountBalance::Supervisor),
            _ => return None,
        };
        Some(Self { debited, credited })
    }

    /// Returns whether the accumulate host may debit the source.
    /// Only the effective supervisor of the source may debit its supervisor balance.
    fn may_be_debited_by(
        &self,
        accumulate_host: ServiceId,
        source: ServiceId,
        source_supervisor: ServiceId,
    ) -> bool {
        match self.debited {
            AccountBalance::Regular => [source, source_supervisor].contains(&accumulate_host),
            AccountBalance::Supervisor => accumulate_host == source_supervisor,
        }
    }
}

/// Returns whether the account holds `amount` in its `debited` balance, and still covers its threshold balance when its balances lose `footprint_backing_loss` in total.
fn can_debit(
    metadata: &AccountMetadata,
    debited: AccountBalance,
    amount: Balance,
    footprint_backing_loss: Balance,
) -> bool {
    amount <= debited.of(metadata)
        && metadata.footprint_backing_balance()
            >= metadata.threshold_balance_unbounded() + u128::from(footprint_backing_loss)
}

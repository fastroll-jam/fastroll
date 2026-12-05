#[cfg(test)]
mod tests;

use crate::{
    context::InvocationContext,
    error::HostCallError,
    host_functions::{host_function_gas_costs::*, HostCallResult, HostCallReturnCode},
    macros::*,
};
use fr_codec::prelude::*;
use fr_common::{
    constants::constants_encoder::encode_constants_for_fetch_hostcall, workloads::WorkPackage,
    Hash32, Octets, ServiceId, UnsignedGas,
};
use fr_pvm_core::{
    program::types::formatted_program::FormattedProgram,
    state::{state_change::HostCallVMStateChange, vm_state::VMState},
};
use fr_pvm_types::{common::RegValue, invoke_args::RefineInvokeArgs};
use fr_state::{
    provider::HostStateProvider,
    state_utils::get_account_storage_state_key,
    types::{
        AccountMetadata, AccountStorageEntry, AccountStorageEntryExt, AccountStorageUsageDelta,
    },
};
use std::{marker::PhantomData, sync::Arc};

pub struct GeneralHostFunction<S> {
    _phantom: PhantomData<S>,
}
impl<S: HostStateProvider> GeneralHostFunction<S> {
    /// Returns the remaining gas `ϱ'` of the VM state, after charging the gas of this host call.
    pub fn host_gas(vm: &VMState) -> Result<HostCallResult, HostCallError> {
        tracing::debug!("Hostcall invoked: GAS");
        let gas = GAS_GAS;
        check_out_of_gas!(vm.gas_counter, gas);
        let gas_remaining = vm.gas_counter as UnsignedGas - gas;
        tracing::debug!("GAS gas={gas_remaining}");
        continue_with_vm_change!(gas: gas, r7: gas_remaining)
    }

    /// Grows the RW data region of the memory up to the page index `r7` and returns the index after its last page.
    ///
    /// A request at or below the current end, or past the limit `b` below the stack, leaves the region as it is.
    pub fn host_grow_heap(
        vm: &VMState,
        program: &FormattedProgram,
    ) -> Result<HostCallResult, HostCallError> {
        tracing::debug!("Hostcall invoked: GROW_HEAP");
        let rw_data_first_page = program.rw_data_first_page(); // a
        let rw_data_page_limit = program.rw_data_page_limit(); // b
        let rw_data_end_page = rw_data_first_page
            + vm.memory
                .count_writable_pages(rw_data_first_page..rw_data_page_limit); // h
        let requested_end_page = vm.read_reg(7);

        if requested_end_page <= rw_data_end_page as RegValue
            || requested_end_page > rw_data_page_limit as RegValue
        {
            let gas = GROW_HEAP_BASE_GAS;
            check_out_of_gas!(vm.gas_counter, gas);
            return continue_with_vm_change!(gas: gas, r7: rw_data_end_page);
        }

        let gas = GROW_HEAP_BASE_GAS
            + (requested_end_page - rw_data_end_page as RegValue) * GROW_HEAP_GAS_PER_PAGE;
        check_out_of_gas!(vm.gas_counter, gas);

        tracing::debug!("GROW_HEAP pages={rw_data_end_page}..{requested_end_page}");
        Ok(HostCallResult::continue_with_vm_change(
            HostCallVMStateChange {
                gas_charge: gas,
                r7_write: Some(requested_end_page),
                writable_pages: Some(rw_data_first_page..requested_end_page as usize),
                ..Default::default()
            },
        ))
    }

    /// Fetches various data types introduced as arguments of PVM entry-point invocations.
    pub fn host_fetch(
        vm: &VMState,
        context: &mut InvocationContext<S>,
    ) -> Result<HostCallResult, HostCallError> {
        tracing::debug!("Hostcall invoked: FETCH");
        let gas = fetch_gas(vm.read_reg(10), vm.read_reg(9));
        check_out_of_gas!(vm.gas_counter, gas);

        // --- Fetch Data (Err: NONE)

        let Ok(data_id) = vm.read_reg_as_usize(10) else {
            continue_none!(gas)
        };

        let data: &[u8] = match context {
            InvocationContext::X_I(ctx) => match data_id {
                0 => &encode_constants_for_fetch_hostcall()?,
                id @ 7..=13 => {
                    let work_package = &ctx.invoke_args.package;
                    match Self::fetch_work_package_data(work_package, id, vm)? {
                        Some(data) => &data.clone(),
                        None => continue_none!(gas),
                    }
                }
                _ => continue_none!(gas),
            },
            InvocationContext::X_R(ctx) => match data_id {
                0 => &encode_constants_for_fetch_hostcall()?,
                1 => ctx.refine_entropy.as_slice(),
                2 => &ctx.invoke_args.auth_trace,
                id @ 3..=6 => {
                    match Self::fetch_imports_extrinsics_data(&ctx.invoke_args, id, vm)? {
                        Some(data) => &data.clone(),
                        None => continue_none!(gas),
                    }
                }
                id @ 7..=13 => {
                    let work_package = &ctx.invoke_args.package;
                    match Self::fetch_work_package_data(work_package, id, vm)? {
                        Some(data) => &data.clone(),
                        None => continue_none!(gas),
                    }
                }
                _ => continue_none!(gas),
            },
            InvocationContext::X_A(pair) => {
                let x = pair.get_x();
                match data_id {
                    0 => &encode_constants_for_fetch_hostcall()?,
                    1 => x.curr_entropy.as_slice(),
                    14 => &x.invoke_args.inputs.inputs().encode()?,
                    15 => {
                        let acc_inputs = x.invoke_args.inputs.inputs();
                        let Ok(acc_input_idx) = vm.read_reg_as_usize(11) else {
                            continue_none!(gas)
                        };
                        if acc_input_idx < acc_inputs.len() {
                            &acc_inputs[acc_input_idx].encode()?
                        } else {
                            continue_none!(gas)
                        }
                    }
                    _ => continue_none!(gas),
                }
            }
        };

        // --- Check Memory Write Access (Err: Panic)

        let Ok(buf_offset) = vm.read_reg_as_mem_address(7) else {
            host_call_panic!(gas)
        };
        let data_read_offset = vm
            .read_reg_as_usize(8)
            .unwrap_or(data.len())
            .min(data.len());
        let min_data_read_size = data.len().saturating_sub(data_read_offset);
        let data_read_size = vm
            .read_reg_as_usize(9)
            .unwrap_or(min_data_read_size)
            .min(min_data_read_size);

        if !vm
            .memory
            .is_address_range_writable(buf_offset, data_read_size)
        {
            host_call_panic!(gas)
        }

        // --- OK

        tracing::debug!("FETCH id={data_id} len={data_read_size}");
        continue_with_vm_change!(
            gas: gas,
            r7: data.len(),
            mem_offset: buf_offset,
            mem_data: data[data_read_offset..data_read_offset + data_read_size].to_vec()
        )
    }

    fn fetch_work_package_data(
        package: &WorkPackage,
        data_id: usize,
        vm: &VMState,
    ) -> Result<Option<Vec<u8>>, HostCallError> {
        let data = match data_id {
            7 => package.encode().ok(),
            8 => Some(package.config_blob.clone().into_vec()),
            9 => Some(package.auth_token.clone().into_vec()),
            10 => package.context.encode().ok(),
            11 => {
                let mut work_items_buf = Vec::with_capacity(package.work_items.len());
                for item in package.work_items.iter() {
                    let work_item_encoded = match item.encode_for_fetch_hostcall() {
                        Ok(encoded) => encoded,
                        Err(_) => return Ok(None),
                    };
                    work_items_buf.push(work_item_encoded);
                }
                work_items_buf.encode().ok()
            }
            12 => {
                let work_item_idx = vm.read_reg_as_usize(11)?;
                if work_item_idx >= package.work_items.len() {
                    return Ok(None);
                }
                let work_item = &package.work_items[work_item_idx];
                work_item.encode_for_fetch_hostcall().ok()
            }
            13 => {
                let work_item_idx = vm.read_reg_as_usize(11)?;
                if work_item_idx >= package.work_items.len() {
                    return Ok(None);
                }
                let work_item = &package.work_items[work_item_idx];
                Some(work_item.payload_blob.clone().into_vec())
            }
            _ => None,
        };
        Ok(data)
    }

    fn fetch_imports_extrinsics_data(
        invoke_args: &RefineInvokeArgs,
        data_id: usize,
        vm: &VMState,
    ) -> Result<Option<Vec<u8>>, HostCallError> {
        let data = match data_id {
            3 => {
                let items = &invoke_args.package.work_items;
                let item_idx = vm.read_reg_as_usize(11)?;
                let xt_idx = vm.read_reg_as_usize(12)?;
                if item_idx < items.len() && xt_idx < items[item_idx].extrinsic_data_info.len() {
                    let xt_info = &items[item_idx].extrinsic_data_info[xt_idx];
                    invoke_args.extrinsic_data_map.get(xt_info).cloned()
                } else {
                    None
                }
            }
            4 => {
                let items = &invoke_args.package.work_items;
                let item_idx = invoke_args.item_idx;
                let xt_idx = vm.read_reg_as_usize(11)?;
                if xt_idx < items[item_idx].extrinsic_data_info.len() {
                    let xt_info = &items[item_idx].extrinsic_data_info[xt_idx];
                    invoke_args.extrinsic_data_map.get(xt_info).cloned()
                } else {
                    None
                }
            }
            5 => {
                let item_idx = vm.read_reg_as_usize(11)?;
                let segment_idx = vm.read_reg_as_usize(12)?;
                let imports = &invoke_args.import_segments;
                if item_idx < imports.len() && segment_idx < imports[item_idx].len() {
                    Some(imports[item_idx][segment_idx].as_ref().to_vec())
                } else {
                    None
                }
            }
            6 => {
                let item_idx = invoke_args.item_idx;
                let segment_idx = vm.read_reg_as_usize(11)?;
                let imports = &invoke_args.import_segments;
                if segment_idx < imports[item_idx].len() {
                    Some(imports[item_idx][segment_idx].as_ref().to_vec())
                } else {
                    None
                }
            }
            _ => None,
        };
        Ok(data)
    }

    /// Fetches the preimage of the specified hash from the given service account's preimage storage
    /// and writes it into memory.
    pub async fn host_lookup(
        service_id: ServiceId,
        vm: &VMState,
        state_provider: Arc<S>,
        context: &mut InvocationContext<S>,
    ) -> Result<HostCallResult, HostCallError> {
        tracing::debug!("Hostcall invoked: LOOKUP");
        let gas = LOOKUP_BASE_GAS.saturating_add(memory_sized_gas(
            LOOKUP_GAS_PER_1024_OCTETS,
            vm.read_reg(11),
        ));
        check_out_of_gas!(vm.gas_counter, gas);
        let accounts_sandbox = get_mut_accounts_sandbox!(context);

        // --- Read from Memory (Err: Panic)

        let Ok(hash_offset) = vm.read_reg_as_mem_address(8) else {
            host_call_panic!(gas)
        };

        if !vm.memory.is_address_range_readable(hash_offset, 32) {
            host_call_panic!(gas)
        }
        // Read preimage storage key (hash) from the memory
        let Ok(hash_octets) = vm.memory.read_bytes(hash_offset, 32) else {
            host_call_panic!(gas)
        };
        let hash = Hash32::decode(&mut hash_octets.as_slice())?;

        // --- Check Preimage (Err: NONE)

        let service_id_reg = vm.read_reg(7);
        let service_id = if service_id_reg == u64::MAX {
            service_id
        } else {
            let Ok(service_id_reg) = vm.read_reg_as_service_id(7) else {
                continue_none!(gas)
            };
            service_id_reg
        };
        let Ok(Some(entry)) = accounts_sandbox
            .get_account_preimages_entry(state_provider, service_id, &hash)
            .await
        else {
            continue_none!(gas)
        };

        // --- Check Memory Write Access (Err: Panic)

        let preimage_size = entry.value.len();
        let preimage_offset = vm
            .read_reg_as_usize(10)
            .unwrap_or(preimage_size)
            .min(preimage_size);
        let min_lookup_size = preimage_size.saturating_sub(preimage_offset);
        let lookup_size = vm
            .read_reg_as_usize(11)
            .unwrap_or(min_lookup_size)
            .min(min_lookup_size);

        let Ok(buf_offset) = vm.read_reg_as_mem_address(9) else {
            host_call_panic!(gas)
        };
        if !vm.memory.is_address_range_writable(buf_offset, lookup_size) {
            host_call_panic!(gas)
        }

        // --- OK

        tracing::debug!("LOOKUP key={hash} len={lookup_size}");
        continue_with_vm_change!(
            gas: gas,
            r7: preimage_size,
            mem_offset: buf_offset,
            mem_data: entry.value[preimage_offset..preimage_offset + lookup_size].to_vec()
        )
    }

    /// Fetches the storage entry value of the specified storage key from the given service account's
    /// storage and writes it into memory.
    pub async fn host_read(
        service_id: ServiceId,
        vm: &VMState,
        state_provider: Arc<S>,
        context: &mut InvocationContext<S>,
    ) -> Result<HostCallResult, HostCallError> {
        tracing::debug!("Hostcall invoked: READ");
        let gas = READ_BASE_GAS
            .saturating_add(memory_sized_gas(
                READ_KEY_GAS_PER_1024_OCTETS,
                vm.read_reg(9),
            ))
            .saturating_add(memory_sized_gas(
                READ_VALUE_GAS_PER_1024_OCTETS,
                vm.read_reg(12),
            ));
        check_out_of_gas!(vm.gas_counter, gas);
        let accounts_sandbox = get_mut_accounts_sandbox!(context);

        // --- Read from Memory (Err: Panic)

        let service_id_reg = vm.read_reg(7);
        let Ok(key_offset) = vm.read_reg_as_mem_address(8) else {
            host_call_panic!(gas)
        };
        let Ok(key_size) = vm.read_reg_as_usize(9) else {
            host_call_panic!(gas)
        };

        if !vm.memory.is_address_range_readable(key_offset, key_size) {
            host_call_panic!(gas)
        }
        let Ok(storage_key) = vm.memory.read_bytes(key_offset, key_size) else {
            host_call_panic!(gas)
        };
        let storage_key = Octets::from_vec(storage_key);

        // --- Check Storage Entry (Err: NONE)

        let service_id = if service_id_reg == u64::MAX {
            service_id
        } else {
            let Ok(service_id_reg) = vm.read_reg_as_service_id(7) else {
                continue_none!(gas)
            };
            service_id_reg
        };
        let Ok(Some(entry)) = accounts_sandbox
            .get_account_storage_entry(state_provider, service_id, &storage_key)
            .await
        else {
            continue_none!(gas)
        };

        let storage_val_size = entry.value.len();
        let storage_val_offset = vm
            .read_reg_as_usize(11)
            .unwrap_or(storage_val_size)
            .min(storage_val_size);
        let min_read_len = storage_val_size.saturating_sub(storage_val_offset);
        let read_len = vm
            .read_reg_as_usize(12)
            .unwrap_or(min_read_len)
            .min(min_read_len);

        // --- Additionally Check Memory Write Access (Err: Panic)

        let Ok(buf_offset) = vm.read_reg_as_mem_address(10) else {
            host_call_panic!(gas)
        };
        if !vm.memory.is_address_range_writable(buf_offset, read_len) {
            host_call_panic!(gas)
        }

        // --- OK

        tracing::debug!("READ key={storage_key} len={read_len}");
        continue_with_vm_change!(
            gas: gas,
            r7: storage_val_size,
            mem_offset: buf_offset,
            mem_data: entry.value[storage_val_offset..storage_val_offset + read_len].to_vec()
        )
    }

    /// Writes an entry to the storage of the service account hosting the code being executed,
    /// using a key and value read from the memory.
    /// If the value size is zero, the entry corresponding to the key is removed.
    /// The size of the previous value, if any, is returned via the register.
    pub async fn host_write(
        service_id: ServiceId,
        vm: &VMState,
        state_provider: Arc<S>,
        context: &mut InvocationContext<S>,
    ) -> Result<HostCallResult, HostCallError> {
        tracing::debug!("Hostcall invoked: WRITE");
        let gas = WRITE_BASE_GAS
            .saturating_add(memory_sized_gas(
                WRITE_KEY_GAS_PER_1024_OCTETS,
                vm.read_reg(8),
            ))
            .saturating_add(memory_sized_gas(
                WRITE_VALUE_GAS_PER_1024_OCTETS,
                vm.read_reg(10),
            ));
        check_out_of_gas!(vm.gas_counter, gas);
        let accounts_sandbox = get_mut_accounts_sandbox!(context);

        // --- Read from Memory (Err: Panic)

        let Ok(key_offset) = vm.read_reg_as_mem_address(7) else {
            host_call_panic!(gas)
        };
        let Ok(key_size) = vm.read_reg_as_usize(8) else {
            host_call_panic!(gas)
        };
        let Ok(value_offset) = vm.read_reg_as_mem_address(9) else {
            host_call_panic!(gas)
        };
        let Ok(value_size) = vm.read_reg_as_usize(10) else {
            host_call_panic!(gas)
        };

        if !vm.memory.is_address_range_readable(key_offset, key_size)
            || (value_size > 0
                && !vm
                    .memory
                    .is_address_range_readable(value_offset, value_size))
        {
            host_call_panic!(gas)
        }
        let Ok(storage_key) = vm.memory.read_bytes(key_offset, key_size) else {
            host_call_panic!(gas)
        };
        let storage_key = Octets::from_vec(storage_key);

        // Threshold balance change simulation
        let maybe_prev_storage_entry = accounts_sandbox
            .get_account_storage_entry(state_provider.clone(), service_id, &storage_key)
            .await
            .ok()
            .flatten();

        let new_storage_entry = if value_size == 0 {
            None
        } else {
            let Ok(write_val) = vm.memory.read_bytes(value_offset, value_size) else {
                host_call_panic!(gas)
            };

            Some(AccountStorageEntryExt::from_entry(
                &storage_key,
                AccountStorageEntry {
                    value: Octets::from_vec(write_val),
                },
            ))
        };

        let storage_usage_delta = AccountMetadata::calculate_storage_usage_delta(
            maybe_prev_storage_entry.as_ref(),
            new_storage_entry.as_ref(),
        )
        .unwrap_or_default(); // Attempting to delete a storage entry that doesn't exist is basically a no-op

        // --- Check Balance (Err: FULL)

        if !storage_usage_delta.is_zero() {
            let metadata = accounts_sandbox
                .get_account_metadata(state_provider.clone(), service_id)
                .await?
                .ok_or(HostCallError::AccountNotFound(service_id))?; // unreachable (accumulate host / transfer subject account not found)

            // A footprint out of range also gives `FULL`
            let Some(simulated_threshold_balance) =
                metadata.simulate_threshold_balance_after_mutation(Some(storage_usage_delta), None)
            else {
                continue_full!(gas)
            };

            if simulated_threshold_balance > metadata.footprint_backing_balance() {
                continue_full!(gas)
            }
        }

        // --- OK

        // Apply the state change
        if let Some(new_entry) = new_storage_entry {
            accounts_sandbox
                .insert_account_storage_entry(
                    state_provider.clone(),
                    service_id,
                    storage_key.clone(),
                    new_entry,
                )
                .await
                .map_err(|_| HostCallError::AccountStorageInsertionFailed)?; // unreachable (accumulate host / transfer subject account not found)
        } else {
            // Remove the entry if the size of the new entry value is zero
            accounts_sandbox
                .remove_account_storage_entry(
                    state_provider.clone(),
                    service_id,
                    storage_key.clone(),
                )
                .await
                .map_err(|_| HostCallError::AccountStorageRemovalFailed)?; // unreachable (accumulate host / transfer subject account not found)
        }

        // Update storage footprints
        accounts_sandbox
            .update_account_footprints(
                state_provider,
                service_id,
                AccountStorageUsageDelta {
                    storage_delta: storage_usage_delta,
                    ..Default::default()
                },
            )
            .await?;

        tracing::debug!(
            "WRITE s={service_id} key={storage_key} state_key={} len={value_size}",
            get_account_storage_state_key(service_id, &storage_key)?,
        );

        let prev_storage_val_size_or_return_code = if let Some(ref entry) = maybe_prev_storage_entry
        {
            entry.value.len() as u64
        } else {
            HostCallReturnCode::NONE as u64
        };
        continue_with_vm_change!(gas: gas,r7: prev_storage_val_size_or_return_code)
    }

    /// Retrieves the metadata of the specified account in a serialized format.
    pub async fn host_info(
        service_id: ServiceId,
        vm: &VMState,
        state_provider: Arc<S>,
        context: &mut InvocationContext<S>,
    ) -> Result<HostCallResult, HostCallError> {
        tracing::debug!("Hostcall invoked: INFO");
        let gas = INFO_GAS;
        check_out_of_gas!(vm.gas_counter, gas);
        let accounts_sandbox = get_mut_accounts_sandbox!(context);

        // --- Get Service Info (Err: NONE)

        let service_id_reg = vm.read_reg(7);
        let service_id = if service_id_reg == u64::MAX {
            service_id
        } else {
            let Ok(service_id_reg) = vm.read_reg_as_service_id(7) else {
                continue_none!(gas)
            };
            service_id_reg
        };
        let Ok(Some(metadata)) = accounts_sandbox
            .get_account_metadata(state_provider, service_id)
            .await
        else {
            continue_none!(gas)
        };
        // Encode account metadata with JAM Codec
        let info = metadata.encode_for_info_hostcall()?;

        // --- Check Memory Write Access (Err: Panic)

        let info_read_offset = match vm.read_reg_as_usize(9) {
            Ok(info_read_offset_reg) => info_read_offset_reg.min(info.len()),
            Err(_) => info.len(),
        };
        let info_blob_len_minus_offset = info.len().saturating_sub(info_read_offset);

        let info_write_len = match vm.read_reg_as_usize(10) {
            Ok(info_write_len_reg) => info_write_len_reg.min(info_blob_len_minus_offset),
            Err(_) => info_blob_len_minus_offset,
        };

        let Ok(buf_offset) = vm.read_reg_as_mem_address(8) else {
            host_call_panic!(gas)
        };
        if !vm
            .memory
            .is_address_range_writable(buf_offset, info_write_len)
        {
            host_call_panic!(gas)
        }

        // --- OK

        tracing::debug!("INFO service_id={service_id} len={info_write_len}");
        continue_with_vm_change!(
            gas: gas,
            r7: info.len() as RegValue,
            mem_offset: buf_offset,
            mem_data: info[info_read_offset..info_read_offset + info_write_len].to_vec()
        )
    }
}

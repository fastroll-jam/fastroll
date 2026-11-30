use fr_codec::prelude::*;
use fr_common::{CodeHash, Octets, ServiceId};
use fr_crypto::{hash, Blake2b256};
use fr_state::{
    manager::StateManager,
    types::{AccountLookupsEntry, AccountPreimagesEntry, Timeslot},
};
use std::error::Error;

/// Encodes a standard program of one `trap`, with metadata that fills it up to `program_len` octets.
pub(crate) fn trap_program_filled_with_metadata(
    program_len: usize,
) -> Result<Vec<u8>, Box<dyn Error>> {
    // Zero section sizes, so no RO or RW data, extra heap pages or stack
    let mut program_after_metadata = vec![0; 3 + 3 + 2 + 3];
    // Code blob of one `trap` (opcode 0) and an empty jump table
    let code_blob = [0, 0, 1, 0, 0b1];
    program_after_metadata.extend((code_blob.len() as u32).encode_fixed(4)?);
    program_after_metadata.extend(code_blob);

    // The length prefix of the metadata also counts toward `program_len`
    let metadata_and_prefix_len = program_len - program_after_metadata.len();
    let metadata_len = metadata_and_prefix_len - metadata_and_prefix_len.encode()?.len();
    let mut program = metadata_len.encode()?;
    program.extend(vec![0; metadata_len]);
    program.extend(program_after_metadata);
    if program.len() != program_len {
        return Err(format!("No metadata fills the program up to {program_len} octets").into());
    }
    Ok(program)
}

/// Adds `code` as a preimage of the service `service_id`, available from timeslot 0, and returns its hash.
pub(crate) async fn add_code_preimage(
    state_manager: &StateManager,
    service_id: ServiceId,
    code: Vec<u8>,
) -> Result<CodeHash, Box<dyn Error>> {
    let code_hash = hash::<Blake2b256>(&code)?;
    state_manager
        .add_account_lookups_entry(
            service_id,
            (code_hash.clone(), code.len() as u32),
            AccountLookupsEntry {
                value: vec![Timeslot(0)].try_into()?,
            },
        )
        .await?;
    state_manager
        .add_account_preimages_entry(
            service_id,
            &code_hash,
            AccountPreimagesEntry {
                value: Octets::from_vec(code),
            },
        )
        .await?;
    Ok(code_hash)
}

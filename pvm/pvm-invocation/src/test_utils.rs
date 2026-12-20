use fr_codec::prelude::*;
use fr_common::{Balance, CodeHash, Octets, ServiceId};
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
    // Code blob of one `trap` (opcode 0) and an empty jump table
    program_filled_with_metadata(&[0, 0, 1, 0, 0b1], program_len)
}

/// Encodes a standard program whose `accumulate` entry point halts with an output of 32 octets, with metadata that fills it up to `program_len` octets.
pub(crate) fn accumulate_program_yielding_hash(
    program_len: usize,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let code = [
        0, 0, 0, 0, 0, // `trap` (opcode 0) up to the entry point at 5
        51, 8, 32, // `load_imm` (opcode 51) of the output length into register 8
        50, 0, // `jump_ind` (opcode 50) to the halt address in register 0
    ];
    let instruction_bitmask = [0b0011_1111, 0b0000_0001];
    program_filled_with_metadata(&code_blob(&code, &instruction_bitmask), program_len)
}

/// Encodes a standard program whose `accumulate` entry point makes a deferred transfer of `amount` to `receiver`, then halts.
/// The transfer credits the regular balance, with a memo of zeros and a gas limit of 0.
pub(crate) fn accumulate_program_transferring(
    receiver: ServiceId,
    amount: Balance,
) -> Result<Vec<u8>, Box<dyn Error>> {
    // A 1-octet immediate is sign-extended, so each value must be below 128
    let receiver = i8::try_from(receiver)? as u8;
    let amount = i8::try_from(amount)? as u8;
    // `transfer` takes the source, the receiver, the balance flags, the amount, the gas limit `l` and the memo address `o` in registers 7 to 12
    // The source `2^64 - 1` is the accumulate host, and `o` is 64 octets past the start of the arguments, in the zero padding of their page
    let code = [
        0, 0, 0, 0, 0, // `trap` (opcode 0) up to the entry point at 5
        149, 0x7C, 64, // `add_imm_64` (opcode 149) of 64 to register 7 into register 12
        51, 7, 0xFF, // `load_imm` (opcode 51) of `2^64 - 1` into register 7
        51, 8, receiver, // `load_imm` of the receiver into register 8
        51, 9, // `load_imm` of 0, which debits and credits regular balances, into register 9
        51, 10, amount, // `load_imm` of the amount into register 10
        51, 11, // `load_imm` of 0 into register 11
        10, 22, // `ecalli` (opcode 10) of `transfer` (22)
        50, 0, // `jump_ind` (opcode 50) to the halt address in register 0
    ];
    let instruction_bitmask = [0b0011_1111, 0b0100_1001, 0b1010_1001, 0b0000_0000];
    program_filled_with_metadata(&code_blob(&code, &instruction_bitmask), 100)
}

/// Encodes a code blob of `code` and its `instruction_bitmask`, with an empty jump table.
fn code_blob(code: &[u8], instruction_bitmask: &[u8]) -> Vec<u8> {
    let mut code_blob = vec![0, 0, code.len() as u8];
    code_blob.extend(code);
    code_blob.extend(instruction_bitmask);
    code_blob
}

/// Encodes a standard program of `code_blob`, with metadata that fills it up to `program_len` octets.
fn program_filled_with_metadata(
    code_blob: &[u8],
    program_len: usize,
) -> Result<Vec<u8>, Box<dyn Error>> {
    // Zero section sizes, so no RO or RW data, extra heap pages or stack
    let mut program_after_metadata = vec![0; 3 + 3 + 2 + 3];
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

use crate::{error::VMCoreError, utils::VMUtils};
use fr_codec::prelude::*;
use fr_pvm_types::constants::{
    INIT_INPUT_SIZE, INIT_ZONE_SIZE, PAGE_SIZE, STANDARD_PROGRAM_SIZE_LIMIT,
};

/// Sections of a standard JAM program blob, decoded by `Y` without its opaque metadata `m`.
///
/// The blob holds the metadata, the section sizes, the RO and RW data, then the code size and the code blob, in the order of GP "Standard Program Initialization".
pub struct FormattedProgram {
    /// `|o|`: Read-only data size
    pub static_size: u32,
    /// `|w|`: Read-write data size
    pub heap_size: u32,
    /// `z`: Extra heap allocation in pages
    pub extra_heap_pages: u16,
    /// `s`: Stack area size
    pub stack_size: u32,
    /// `o`: Read-only data of the program
    pub static_data: Vec<u8>,
    /// `w`: Read-write data of the program
    pub heap_data: Vec<u8>,
    /// `|c|`: Program code size
    pub code_size: u32,
    /// `c`: Program code blob; encoding of instructions, an opcode bitmask and a dynamic jump table.
    pub code: Vec<u8>,
}

impl JamDecode for FormattedProgram {
    fn decode<I: JamInput>(input: &mut I) -> Result<Self, JamCodecError>
    where
        Self: Sized,
    {
        // Skip the length-prefixed metadata `m`, which `Y` ignores, after checking its length so that a forged length allocates nothing
        let metadata_len = usize::decode(input)?;
        if metadata_len > input.remaining_len() {
            return Err(JamCodecError::InputError(format!(
                "Metadata length ({metadata_len}) exceeds the remaining program blob"
            )));
        }
        Vec::<u8>::decode_fixed(input, metadata_len)?;

        let static_size = u32::decode_fixed(input, 3)?;
        let heap_size = u32::decode_fixed(input, 3)?;
        let extra_heap_pages = u16::decode_fixed(input, 2)?;
        let stack_size = u32::decode_fixed(input, 3)?;
        let static_data = Vec::<u8>::decode_fixed(input, static_size as usize)?; // no length prefix
        let heap_data = Vec::<u8>::decode_fixed(input, heap_size as usize)?; // no length prefix
        let code_size = u32::decode_fixed(input, 4)?;
        let code = Vec::<u8>::decode_fixed(input, code_size as usize)?; // no length prefix

        Ok(Self {
            static_size,
            heap_size,
            extra_heap_pages,
            stack_size,
            static_data,
            heap_data,
            code_size,
            code,
        })
    }
}

impl FormattedProgram {
    /// Decodes a standard JAM program blob for `Y` of `Ψ_M`, failing on any octet after the code blob.
    pub fn from_standard_program(standard_program: &[u8]) -> Result<Self, VMCoreError> {
        let mut input = standard_program;
        let formatted_program = Self::decode(&mut input)?;
        if !input.is_empty() {
            return Err(VMCoreError::InvalidProgram);
        }
        Ok(formatted_program)
    }

    /// Returns `a` of `grow_heap`, the index of the first page of the RW data region.
    pub fn rw_data_first_page(&self) -> usize {
        (2 * INIT_ZONE_SIZE + VMUtils::zone_align(self.static_size as usize)) / PAGE_SIZE
    }

    /// Returns `b` of `grow_heap`, the page index plus one of the last page the RW data region can grow to.
    ///
    /// The stack size is rounded up to a zone, so the region ends at least a zone below the stack.
    pub fn rw_data_page_limit(&self) -> usize {
        ((1 << 32)
            - 3 * INIT_ZONE_SIZE
            - INIT_INPUT_SIZE
            - VMUtils::zone_align(self.stack_size as usize))
            / PAGE_SIZE
    }

    pub fn is_program_size_valid(&self) -> bool {
        5 * INIT_ZONE_SIZE
            + VMUtils::zone_align(self.static_size as usize)
            + VMUtils::zone_align(
                self.heap_size as usize + (self.extra_heap_pages as usize) * PAGE_SIZE,
            )
            + VMUtils::zone_align(self.stack_size as usize)
            + INIT_INPUT_SIZE
            <= STANDARD_PROGRAM_SIZE_LIMIT
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    /// Encodes a standard program of `metadata`, `static_data` and `code`, with every other section empty.
    fn standard_program(
        metadata: &[u8],
        static_data: &[u8],
        code: &[u8],
    ) -> Result<Vec<u8>, Box<dyn Error>> {
        let mut program = metadata.len().encode()?;
        program.extend_from_slice(metadata);
        program.extend((static_data.len() as u32).encode_fixed(3)?);
        program.extend([0; 3 + 2 + 3]);
        program.extend_from_slice(static_data);
        program.extend((code.len() as u32).encode_fixed(4)?);
        program.extend_from_slice(code);
        Ok(program)
    }

    #[test]
    fn test_from_standard_program_skips_metadata() -> Result<(), Box<dyn Error>> {
        let static_data = [1, 2, 3];
        let code = [4, 5];
        // Metadata of 200 octets takes a 2-octet length prefix, and its octets are raw, not compact integers
        for metadata in [vec![], vec![0xFF; 200]] {
            let program = FormattedProgram::from_standard_program(&standard_program(
                &metadata,
                &static_data,
                &code,
            )?)?;
            assert_eq!(program.static_data, static_data);
            assert_eq!(program.code, code);
        }
        Ok(())
    }
}

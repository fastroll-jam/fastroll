use fr_pvm_types::{
    common::MemAddress,
    constants::{INIT_ZONE_SIZE, MEMORY_SIZE, PAGE_SIZE},
};
use std::ops::Range;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum MemoryError {
    #[error("Forbidden memory access (address below 2^16): {0}")]
    Forbidden(MemAddress),
    #[error("Invalid page index: {0}")]
    InvalidPageIndex(usize),
    #[error("Memory access violation: (address: {0})")]
    AccessViolation(MemAddress),
}

/// Memory Cell Access Types.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum AccessType {
    #[default]
    Inaccessible,
    ReadOnly,
    ReadWrite,
}

pub fn mem_address(page_index: usize, offset: usize) -> MemAddress {
    (page_index * PAGE_SIZE + offset) as MemAddress
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Memory {
    data: Vec<u8>,
    page_accesses: Vec<AccessType>,
    page_size: usize,
    total_pages: usize,
}

impl Memory {
    pub fn new(size: usize, page_size: usize) -> Self {
        let total_pages = size.div_ceil(page_size);
        Self {
            data: vec![0; size],
            page_accesses: vec![AccessType::Inaccessible; total_pages],
            page_size,
            total_pages,
        }
    }

    /// Validates if the given page index is within the valid range.
    #[inline(always)]
    fn validate_page_index_bound(&self, page_index: usize) -> Result<(), MemoryError> {
        if page_index >= self.total_pages {
            Err(MemoryError::InvalidPageIndex(page_index))
        } else {
            Ok(())
        }
    }

    #[inline(always)]
    pub fn get_page_and_offset(&self, address: MemAddress) -> (usize, usize) {
        let page_index = (address as usize) / self.page_size;
        let offset = (address as usize) % self.page_size;
        (page_index, offset)
    }

    /// Sets the access type for the memory page at the given index.
    fn set_page_access(
        &mut self,
        page_index: usize,
        access: AccessType,
    ) -> Result<(), MemoryError> {
        self.validate_page_index_bound(page_index)?;
        self.page_accesses[page_index] = access;
        Ok(())
    }

    /// Sets the access type for a range of memory pages.
    pub fn set_page_range_access(
        &mut self,
        page_range: Range<usize>,
        access: AccessType,
    ) -> Result<(), MemoryError> {
        if page_range.is_empty() {
            return Ok(());
        }
        for page_index in page_range {
            self.set_page_access(page_index, access)?;
        }
        Ok(())
    }

    /// Sets the access type for a memory range specified by start and end addresses.
    pub fn set_address_range_access(
        &mut self,
        address_range: Range<MemAddress>,
        access: AccessType,
    ) -> Result<(), MemoryError> {
        if address_range.is_empty() {
            return Ok(());
        }
        let (start_page_index, _) = self.get_page_and_offset(address_range.start);
        let (end_page_index, _) = self.get_page_and_offset(address_range.end.saturating_sub(1));

        self.set_page_range_access(start_page_index..end_page_index + 1, access)?;
        Ok(())
    }

    /// Check if a memory page is readable.
    #[inline(always)]
    fn is_page_readable(&self, page_index: usize) -> bool {
        matches!(
            self.page_accesses.get(page_index),
            Some(AccessType::ReadOnly | AccessType::ReadWrite)
        )
    }

    /// Check if a memory cell at the given address is in a readable page.
    #[allow(dead_code)]
    fn is_address_readable(&self, address: MemAddress) -> bool {
        let (page_index, _) = self.get_page_and_offset(address);
        self.is_page_readable(page_index)
    }

    /// Check if a range of memory pages is readable.
    pub fn is_page_range_readable(&self, page_range: Range<usize>) -> bool {
        page_range
            .clone()
            .all(|page_index| self.is_page_readable(page_index))
    }

    /// Check if a range of memory cells is readable.
    pub fn is_address_range_readable(&self, start: MemAddress, length: usize) -> bool {
        if length == 0 {
            return true;
        }
        let start_usize = start as usize;
        let end = match start_usize
            .checked_add(length)
            .and_then(|end| end.checked_sub(1))
        {
            Some(end) => end,
            None => return false,
        };
        if end >= self.data.len() {
            return false;
        }
        let (start_page, _) = self.get_page_and_offset(start);
        let (end_page, _) = self.get_page_and_offset(end as MemAddress);
        self.is_page_range_readable(start_page..end_page + 1)
    }

    /// Check if a memory page is writable.
    #[inline(always)]
    fn is_page_writable(&self, page_index: usize) -> bool {
        matches!(
            self.page_accesses.get(page_index),
            Some(AccessType::ReadWrite)
        )
    }

    /// Check if a memory cell at the given address is in a writable page.
    #[allow(dead_code)]
    fn is_address_writable(&self, address: MemAddress) -> bool {
        let (page_index, _) = self.get_page_and_offset(address);
        self.is_page_writable(page_index)
    }

    /// Check if a range of memory pages is writable.
    pub fn is_page_range_writable(&self, page_range: Range<usize>) -> bool {
        page_range
            .clone()
            .all(|page_index| self.is_page_writable(page_index))
    }

    /// Counts the writable pages in a range of memory pages.
    pub fn count_writable_pages(&self, page_range: Range<usize>) -> usize {
        page_range
            .filter(|&page_index| self.is_page_writable(page_index))
            .count()
    }

    /// Check if a range of memory cells is writable.
    pub fn is_address_range_writable(&self, start: MemAddress, length: usize) -> bool {
        if length == 0 {
            return true;
        }
        let start_usize = start as usize;
        let end = match start_usize
            .checked_add(length)
            .and_then(|end| end.checked_sub(1))
        {
            Some(end) => end,
            None => return false,
        };
        if end >= self.data.len() {
            return false;
        }
        let (start_page, _) = self.get_page_and_offset(start);
        let (end_page, _) = self.get_page_and_offset(end as MemAddress);
        self.is_page_range_writable(start_page..end_page + 1)
    }

    /// Returns the cells that an access to `length` octets from `address` touches, or the error for its lowest inaccessible index.
    /// It follows the memory-access rule `ε^μ` of GP "Single-Step State Transition". An index below `2^16` gives `Forbidden`. An index in a page that `is_page_accessible` rejects, or past a memory smaller than `2^32`, gives `AccessViolation`.
    /// An index of `2^32` or more wraps to address 0, so an access across `2^32` whose pages below it are all accessible gives `Forbidden`.
    fn accessible_range(
        &self,
        address: MemAddress,
        length: usize,
        is_page_accessible: impl Fn(&Self, usize) -> bool,
    ) -> Result<Range<usize>, MemoryError> {
        if address < INIT_ZONE_SIZE as MemAddress {
            return Err(MemoryError::Forbidden(address));
        }
        let start = address as usize;
        let end = start.saturating_add(length);
        let memory_end = self.data.len();

        if start < memory_end {
            let (start_page, _) = self.get_page_and_offset(address);
            let end_page = end.min(memory_end).div_ceil(self.page_size);
            if let Some(page_index) =
                (start_page..end_page).find(|&page_index| !is_page_accessible(self, page_index))
            {
                return Err(MemoryError::AccessViolation(mem_address(page_index, 0)));
            }
        }
        if end > memory_end {
            let lowest_inaccessible_address = (start.max(memory_end) % MEMORY_SIZE) as MemAddress;
            return Err(
                if lowest_inaccessible_address < INIT_ZONE_SIZE as MemAddress {
                    MemoryError::Forbidden(lowest_inaccessible_address)
                } else {
                    MemoryError::AccessViolation(lowest_inaccessible_address)
                },
            );
        }
        Ok(start..end)
    }

    /// Read a byte from a memory cell at the given address.
    pub fn read_byte(&self, address: MemAddress) -> Result<u8, MemoryError> {
        let range = self.accessible_range(address, 1, Self::is_page_readable)?;
        Ok(self.data[range.start])
    }

    /// Read a specified number of bytes from memory starting at the given address.
    pub fn read_bytes(&self, address: MemAddress, length: usize) -> Result<Vec<u8>, MemoryError> {
        if length == 0 {
            return Ok(Vec::new());
        }
        let range = self.accessible_range(address, length, Self::is_page_readable)?;
        Ok(self.data[range].to_vec())
    }

    /// Reads a fixed-size byte array from memory starting at the given address.
    pub fn read_bytes_fixed<const N: usize>(
        &self,
        address: MemAddress,
    ) -> Result<[u8; N], MemoryError> {
        let mut bytes = [0u8; N];
        if N == 0 {
            return Ok(bytes);
        }
        let range = self.accessible_range(address, N, Self::is_page_readable)?;
        bytes.copy_from_slice(&self.data[range]);
        Ok(bytes)
    }

    /// Write a byte to a memory cell at the given address.
    pub fn write_byte(&mut self, address: MemAddress, value: u8) -> Result<(), MemoryError> {
        let range = self.accessible_range(address, 1, Self::is_page_writable)?;
        self.data[range.start] = value;
        Ok(())
    }

    /// Write a slice of bytes to memory starting at the given address.
    pub fn write_bytes(&mut self, address: MemAddress, bytes: &[u8]) -> Result<(), MemoryError> {
        if bytes.is_empty() {
            return Ok(());
        }

        let range = self.accessible_range(address, bytes.len(), Self::is_page_writable)?;
        self.data[range].copy_from_slice(bytes);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    #[test]
    fn test_access_past_smaller_memory_faults_at_its_end() -> Result<(), Box<dyn Error>> {
        // An inner VM starts with a memory of size 0, so every cell from `2^16` faults
        let first_address = INIT_ZONE_SIZE as MemAddress;
        assert!(matches!(
            Memory::default().read_byte(first_address),
            Err(MemoryError::AccessViolation(address)) if address == first_address
        ));

        // A memory of 17 pages whose last page is readable faults at its end
        let memory_size = 17 * PAGE_SIZE;
        let mut memory = Memory::new(memory_size, PAGE_SIZE);
        memory.set_page_range_access(16..17, AccessType::ReadOnly)?;
        assert!(matches!(
            memory.read_bytes((memory_size - 2) as MemAddress, 4),
            Err(MemoryError::AccessViolation(address)) if address == memory_size as MemAddress
        ));
        Ok(())
    }
}

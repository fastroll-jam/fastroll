use fr_pvm_types::{
    common::MemAddress,
    constants::{INIT_ZONE_SIZE, MEMORY_SIZE, PAGE_SIZE},
};
use std::{collections::BTreeMap, ops::Range};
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

#[derive(Clone, Debug, PartialEq)]
enum MemoryData {
    Dense(Vec<u8>),
    Sparse(BTreeMap<usize, Box<[u8; PAGE_SIZE]>>),
}

impl Default for MemoryData {
    fn default() -> Self {
        Self::Dense(Vec::new())
    }
}

const ACCESS_GROUP_SIZE: usize = 1024;

/// Permissions for dense RAM and lazily allocated groups of inner PVM pages.
#[derive(Clone, Debug, PartialEq)]
enum PageAccesses {
    Dense(Vec<AccessType>),
    Sparse(BTreeMap<usize, Box<[AccessType; ACCESS_GROUP_SIZE]>>),
}

impl Default for PageAccesses {
    fn default() -> Self {
        Self::Dense(Vec::new())
    }
}

impl PageAccesses {
    fn get(&self, page_index: usize) -> AccessType {
        match self {
            Self::Dense(accesses) => accesses.get(page_index).copied().unwrap_or_default(),
            Self::Sparse(groups) => groups
                .get(&(page_index / ACCESS_GROUP_SIZE))
                .map_or(AccessType::Inaccessible, |group| {
                    group[page_index % ACCESS_GROUP_SIZE]
                }),
        }
    }

    /// Updates a validated page range, releasing entirely inaccessible groups.
    fn fill(&mut self, range: Range<usize>, access: AccessType) {
        match self {
            Self::Dense(accesses) => accesses[range].fill(access),
            Self::Sparse(groups) => {
                let mut page = range.start;
                while page < range.end {
                    let group_index = page / ACCESS_GROUP_SIZE;
                    let offset = page % ACCESS_GROUP_SIZE;
                    let length = (range.end - page).min(ACCESS_GROUP_SIZE - offset);
                    if access == AccessType::Inaccessible {
                        if let Some(group) = groups.get_mut(&group_index) {
                            group[offset..offset + length].fill(access);
                            if group
                                .iter()
                                .all(|&access| access == AccessType::Inaccessible)
                            {
                                groups.remove(&group_index);
                            }
                        }
                    } else {
                        let group = groups.entry(group_index).or_insert_with(|| {
                            Box::new([AccessType::Inaccessible; ACCESS_GROUP_SIZE])
                        });
                        group[offset..offset + length].fill(access);
                    }
                    page += length;
                }
            }
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Memory {
    data: MemoryData,
    page_accesses: PageAccesses,
    page_size: usize,
    total_pages: usize,
}

impl Memory {
    pub fn new(size: usize, page_size: usize) -> Self {
        let total_pages = size.div_ceil(page_size);
        Self {
            data: MemoryData::Dense(vec![0; size]),
            page_accesses: PageAccesses::Dense(vec![AccessType::Inaccessible; total_pages]),
            page_size,
            total_pages,
        }
    }

    /// Creates the initially inaccessible, zero-filled 32-bit RAM of an inner PVM.
    pub fn new_inner() -> Self {
        let total_pages = MEMORY_SIZE / PAGE_SIZE;
        Self {
            data: MemoryData::Sparse(BTreeMap::new()),
            page_accesses: PageAccesses::Sparse(BTreeMap::new()),
            page_size: PAGE_SIZE,
            total_pages,
        }
    }

    fn len(&self) -> usize {
        match &self.data {
            MemoryData::Dense(data) => data.len(),
            MemoryData::Sparse(_) => MEMORY_SIZE,
        }
    }

    fn validate_page_range(&self, page_range: &Range<usize>) -> Result<(), MemoryError> {
        if !page_range.is_empty() && page_range.end > self.total_pages {
            return Err(MemoryError::InvalidPageIndex(
                page_range.start.max(self.total_pages),
            ));
        }
        Ok(())
    }

    #[inline(always)]
    pub fn get_page_and_offset(&self, address: MemAddress) -> (usize, usize) {
        let page_index = (address as usize) / self.page_size;
        let offset = (address as usize) % self.page_size;
        (page_index, offset)
    }

    /// Sets the access type for a range of memory pages.
    pub fn set_page_range_access(
        &mut self,
        page_range: Range<usize>,
        access: AccessType,
    ) -> Result<(), MemoryError> {
        self.validate_page_range(&page_range)?;
        if !page_range.is_empty() {
            self.page_accesses.fill(page_range, access);
        }
        Ok(())
    }

    /// Clears entire pages independent of their prior accessibility, then sets their access type.
    pub fn reset_page_range_access(
        &mut self,
        page_range: Range<usize>,
        access: AccessType,
    ) -> Result<(), MemoryError> {
        self.validate_page_range(&page_range)?;
        if page_range.is_empty() {
            return Ok(());
        }
        match &mut self.data {
            MemoryData::Dense(data) => {
                let start = page_range.start * self.page_size;
                let end = (page_range.end * self.page_size).min(data.len());
                data[start..end].fill(0);
            }
            MemoryData::Sparse(pages) => {
                let allocated_pages: Vec<_> = pages
                    .range(page_range.clone())
                    .map(|(&index, _)| index)
                    .collect();
                for index in allocated_pages {
                    pages.remove(&index);
                }
            }
        }
        self.page_accesses.fill(page_range, access);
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
            AccessType::ReadOnly | AccessType::ReadWrite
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
        if end >= self.len() {
            return false;
        }
        let (start_page, _) = self.get_page_and_offset(start);
        let (end_page, _) = self.get_page_and_offset(end as MemAddress);
        self.is_page_range_readable(start_page..end_page + 1)
    }

    /// Check if a memory page is writable.
    #[inline(always)]
    fn is_page_writable(&self, page_index: usize) -> bool {
        self.page_accesses.get(page_index) == AccessType::ReadWrite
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
        if end >= self.len() {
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
        let memory_end = self.len();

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
        let mut bytes = [0];
        self.read_unchecked(range, &mut bytes);
        Ok(bytes[0])
    }

    /// Read a specified number of bytes from memory starting at the given address.
    pub fn read_bytes(&self, address: MemAddress, length: usize) -> Result<Vec<u8>, MemoryError> {
        if length == 0 {
            return Ok(Vec::new());
        }
        let range = self.accessible_range(address, length, Self::is_page_readable)?;
        if let MemoryData::Dense(data) = &self.data {
            return Ok(data[range].to_vec());
        }
        let mut bytes = vec![0; length];
        self.read_unchecked(range, &mut bytes);
        Ok(bytes)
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
        self.read_unchecked(range, &mut bytes);
        Ok(bytes)
    }

    /// Write a byte to a memory cell at the given address.
    pub fn write_byte(&mut self, address: MemAddress, value: u8) -> Result<(), MemoryError> {
        let range = self.accessible_range(address, 1, Self::is_page_writable)?;
        self.write_unchecked(range, &[value]);
        Ok(())
    }

    /// Write a slice of bytes to memory starting at the given address.
    pub fn write_bytes(&mut self, address: MemAddress, bytes: &[u8]) -> Result<(), MemoryError> {
        if bytes.is_empty() {
            return Ok(());
        }

        let range = self.accessible_range(address, bytes.len(), Self::is_page_writable)?;
        self.write_unchecked(range, bytes);
        Ok(())
    }

    /// Copies validated cells into the zero-initialized output buffer.
    fn read_unchecked(&self, range: Range<usize>, bytes: &mut [u8]) {
        match &self.data {
            MemoryData::Dense(data) => bytes.copy_from_slice(&data[range]),
            MemoryData::Sparse(pages) => {
                let mut address = range.start;
                let mut remaining = bytes;
                while !remaining.is_empty() {
                    let page_index = address / PAGE_SIZE;
                    let offset = address % PAGE_SIZE;
                    let length = remaining.len().min(PAGE_SIZE - offset);
                    let (chunk, rest) = remaining.split_at_mut(length);
                    if let Some(page) = pages.get(&page_index) {
                        chunk.copy_from_slice(&page[offset..offset + length]);
                    }
                    address += length;
                    remaining = rest;
                }
            }
        }
    }

    /// Writes validated cells, materializing only sparse pages that receive data.
    fn write_unchecked(&mut self, range: Range<usize>, bytes: &[u8]) {
        match &mut self.data {
            MemoryData::Dense(data) => data[range].copy_from_slice(bytes),
            MemoryData::Sparse(pages) => {
                let mut address = range.start;
                let mut remaining = bytes;
                while !remaining.is_empty() {
                    let page_index = address / PAGE_SIZE;
                    let offset = address % PAGE_SIZE;
                    let length = remaining.len().min(PAGE_SIZE - offset);
                    let (chunk, rest) = remaining.split_at(length);
                    let page = pages
                        .entry(page_index)
                        .or_insert_with(|| Box::new([0; PAGE_SIZE]));
                    page[offset..offset + length].copy_from_slice(chunk);
                    address += length;
                    remaining = rest;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    #[test]
    fn test_sparse_memory_materializes_only_written_pages() -> Result<(), Box<dyn Error>> {
        let mut memory = Memory::new_inner();
        let page_count = MEMORY_SIZE / PAGE_SIZE;
        let permission_groups = |memory: &Memory| match &memory.page_accesses {
            PageAccesses::Sparse(groups) => groups.len(),
            PageAccesses::Dense(_) => panic!("inner permissions must be sparse"),
        };
        assert_eq!(permission_groups(&memory), 0);
        memory.reset_page_range_access(16..17, AccessType::ReadWrite)?;
        assert_eq!(permission_groups(&memory), 1);
        memory.reset_page_range_access(16..page_count - 1, AccessType::ReadWrite)?;
        let address = (MEMORY_SIZE - 2 * PAGE_SIZE - 1) as MemAddress;
        let count = |memory: &Memory| match &memory.data {
            MemoryData::Sparse(pages) => pages.len(),
            MemoryData::Dense(_) => panic!("inner memory must be sparse"),
        };
        assert_eq!(memory.read_bytes_fixed::<4>(address)?, [0; 4]);
        assert_eq!(count(&memory), 0);
        memory.write_bytes(address, &[1, 2, 3, 4])?;
        assert_eq!(count(&memory), 2);
        assert_eq!(memory.read_bytes_fixed::<4>(address)?, [1, 2, 3, 4]);
        memory.reset_page_range_access(page_count - 2..page_count - 1, AccessType::ReadOnly)?;
        assert_eq!(count(&memory), 1);
        assert_eq!(memory.read_bytes_fixed::<4>(address)?, [1, 0, 0, 0]);
        memory.reset_page_range_access(16..page_count - 1, AccessType::Inaccessible)?;
        assert_eq!(count(&memory), 0);
        assert_eq!(permission_groups(&memory), 0);
        Ok(())
    }

    #[test]
    fn test_sparse_memory_fault_order_and_atomic_write() -> Result<(), Box<dyn Error>> {
        let mut memory = Memory::new_inner();
        let page_count = MEMORY_SIZE / PAGE_SIZE;
        let unmapped_address = u32::MAX - 1;
        assert!(matches!(memory.read_bytes_fixed::<4>(unmapped_address),
            Err(MemoryError::AccessViolation(address)) if address == (MEMORY_SIZE - PAGE_SIZE) as MemAddress));
        memory.set_page_range_access(page_count - 2..page_count - 1, AccessType::ReadWrite)?;
        let address = (MEMORY_SIZE - PAGE_SIZE - 1) as MemAddress;
        memory.write_byte(address, 7)?;
        assert!(matches!(memory.write_bytes(address, &[1, 2]),
            Err(MemoryError::AccessViolation(fault)) if fault == address + 1));
        assert_eq!(memory.read_byte(address)?, 7);
        assert!(matches!(
            memory.read_byte((INIT_ZONE_SIZE - 1) as MemAddress),
            Err(MemoryError::Forbidden(_))
        ));
        Ok(())
    }

    #[test]
    fn test_access_past_smaller_memory_faults_at_its_end() -> Result<(), Box<dyn Error>> {
        // The default empty memory faults on every cell from `2^16`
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

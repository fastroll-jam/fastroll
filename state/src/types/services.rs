use crate::{
    impl_account_state_component,
    state_utils::{AccountStateComponent, StateComponent, StateEntryType},
    types::Timeslot,
};
use fr_codec::prelude::*;
use fr_common::{
    Balance, CodeHash, LookupsKey, Octets, ServiceId, StorageKey, TimeslotIndex, UnsignedGas,
    MIN_BALANCE_PER_ITEM, MIN_BALANCE_PER_OCTET, MIN_BASIC_BALANCE, SERVICE_ACCOUNT_VERSION,
};
use fr_limited_vec::LimitedVec;
use std::{
    fmt::{Display, Formatter},
    ops::{Deref, DerefMut},
};

#[derive(Clone, Copy, Debug, Default)]
pub struct StorageUsageDelta {
    pub items_count_delta: i32,
    pub octets_delta: i64,
}

impl StorageUsageDelta {
    pub fn new(items_count_delta: i32, octets_delta: i64) -> Self {
        Self {
            items_count_delta,
            octets_delta,
        }
    }
}

#[derive(Debug, Default)]
pub struct AccountStorageUsageDelta {
    pub storage_delta: StorageUsageDelta,
    pub lookups_delta: StorageUsageDelta,
}

#[derive(Debug)]
struct FootprintDelta {
    items_footprint_delta: i32,
    octets_footprint_delta: i64,
}

impl FootprintDelta {
    fn has_delta(&self) -> bool {
        self.items_footprint_delta != 0 || self.octets_footprint_delta != 0
    }
}

#[derive(Debug)]
pub struct AccountFootprintDelta {
    storage_delta: FootprintDelta,
    lookups_delta: FootprintDelta,
}

impl From<AccountStorageUsageDelta> for AccountFootprintDelta {
    fn from(delta: AccountStorageUsageDelta) -> Self {
        Self {
            storage_delta: FootprintDelta {
                items_footprint_delta: delta.storage_delta.items_count_delta,
                octets_footprint_delta: 34 * delta.storage_delta.items_count_delta as i64
                    + delta.storage_delta.octets_delta,
            },
            lookups_delta: FootprintDelta {
                items_footprint_delta: 2 * delta.lookups_delta.items_count_delta,
                octets_footprint_delta: 81 * delta.lookups_delta.items_count_delta as i64
                    + delta.lookups_delta.octets_delta,
            },
        }
    }
}

impl AccountFootprintDelta {
    fn has_delta(&self) -> bool {
        self.storage_delta.has_delta() || self.lookups_delta.has_delta()
    }
}

/// Service account metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountMetadata {
    /// Account version
    pub version: u8,
    /// `c`: Service code hash
    pub code_hash: CodeHash,
    /// `u`: Service id of the designated supervisor, possibly the service itself
    pub supervisor_service_id: ServiceId,
    /// `d`: The timeslot at the creation of the designated supervisor.
    /// A service created later under the same id is not the supervisor.
    pub supervisor_created_at: TimeslotIndex,
    /// `b`: Service account token balance
    pub balance: Balance,
    /// `x`: Supervisor balance, which only the effective supervisor may transfer
    pub supervisor_balance: Balance,
    /// `g`: Service-specific gas limit for `accumulate`
    pub gas_limit_accumulate: UnsignedGas,
    /// `m`: Service-specific gas limit for `on_transfer`
    pub gas_limit_on_transfer: UnsignedGas,
    /// `o`: The number of total octets used by account storages
    pub octets_footprint: u64,
    /// `f`: Gratis storage offset
    pub gratis_storage_offset: Balance,
    /// `i`: The number of entries stored in account storages
    pub items_footprint: u32,
    /// `r`: The timeslot at the account creation
    pub created_at: TimeslotIndex,
    /// `a`: The timeslot at the most recent accumulation
    pub last_accumulate_at: TimeslotIndex,
    ///`p`: Parent service id
    pub parent_service_id: ServiceId,
}
impl_account_state_component!(AccountMetadata, AccountMetadata);

impl Default for AccountMetadata {
    fn default() -> Self {
        Self {
            version: SERVICE_ACCOUNT_VERSION,
            code_hash: CodeHash::default(),
            supervisor_service_id: 0,
            supervisor_created_at: 0,
            balance: 0,
            supervisor_balance: 0,
            gas_limit_accumulate: 0,
            gas_limit_on_transfer: 0,
            octets_footprint: 0,
            gratis_storage_offset: 0,
            items_footprint: 0,
            created_at: 0,
            last_accumulate_at: 0,
            parent_service_id: 0,
        }
    }
}

impl Display for AccountMetadata {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        writeln!(f, "{{")?;
        writeln!(f, "  version: {}", self.version)?;
        writeln!(f, "  code_hash: {}", self.code_hash)?;
        writeln!(f, "  supervisor_service: {}", self.supervisor_service_id)?;
        writeln!(f, "  supervisor_created_at: {}", self.supervisor_created_at)?;
        writeln!(f, "  balance: {}", self.balance)?;
        writeln!(f, "  supervisor_balance: {}", self.supervisor_balance)?;
        writeln!(f, "  gas_limit_acc: {}", self.gas_limit_accumulate)?;
        writeln!(f, "  gas_limit_xfer: {}", self.gas_limit_on_transfer)?;
        writeln!(f, "  octets_footprint: {}", self.octets_footprint)?;
        writeln!(f, "  gratis_storage_offset: {}", self.gratis_storage_offset)?;
        writeln!(f, "  items_footprint: {}", self.items_footprint)?;
        writeln!(f, "  created_at: {}", self.created_at)?;
        writeln!(f, "  last_acc_at: {}", self.last_accumulate_at)?;
        writeln!(f, "  parent_service: {}", self.parent_service_id)?;
        writeln!(f, "  threshold_balance: {}", self.threshold_balance())?;
        write!(f, "}}")
    }
}

impl JamEncode for AccountMetadata {
    fn size_hint(&self) -> usize {
        self.version.size_hint() + self.code_hash.size_hint() + 4 * 2 + 8 * 6 + 4 * 4
    }

    fn encode_to<T: JamOutput>(&self, dest: &mut T) -> Result<(), JamCodecError> {
        self.version.encode_to(dest)?;
        self.code_hash.encode_to(dest)?;
        self.supervisor_service_id.encode_to_fixed(dest, 4)?;
        self.supervisor_created_at.encode_to_fixed(dest, 4)?;
        self.balance.encode_to_fixed(dest, 8)?;
        self.supervisor_balance.encode_to_fixed(dest, 8)?;
        self.gas_limit_accumulate.encode_to_fixed(dest, 8)?;
        self.gas_limit_on_transfer.encode_to_fixed(dest, 8)?;
        self.octets_footprint.encode_to_fixed(dest, 8)?;
        self.gratis_storage_offset.encode_to_fixed(dest, 8)?;
        self.items_footprint.encode_to_fixed(dest, 4)?;
        self.created_at.encode_to_fixed(dest, 4)?;
        self.last_accumulate_at.encode_to_fixed(dest, 4)?;
        self.parent_service_id.encode_to_fixed(dest, 4)?;
        Ok(())
    }
}

impl JamDecode for AccountMetadata {
    fn decode<I: JamInput>(input: &mut I) -> Result<Self, JamCodecError>
    where
        Self: Sized,
    {
        // The GP encodes the version of every service account as 0
        let version = u8::decode(input)?;
        if version != SERVICE_ACCOUNT_VERSION {
            return Err(JamCodecError::InputError(format!(
                "Service account version {version} is not {SERVICE_ACCOUNT_VERSION}"
            )));
        }
        Ok(Self {
            version,
            code_hash: CodeHash::decode(input)?,
            supervisor_service_id: ServiceId::decode_fixed(input, 4)?,
            supervisor_created_at: TimeslotIndex::decode_fixed(input, 4)?,
            balance: Balance::decode_fixed(input, 8)?,
            supervisor_balance: Balance::decode_fixed(input, 8)?,
            gas_limit_accumulate: UnsignedGas::decode_fixed(input, 8)?,
            gas_limit_on_transfer: UnsignedGas::decode_fixed(input, 8)?,
            octets_footprint: u64::decode_fixed(input, 8)?,
            gratis_storage_offset: Balance::decode_fixed(input, 8)?,
            items_footprint: u32::decode_fixed(input, 4)?,
            created_at: TimeslotIndex::decode_fixed(input, 4)?,
            last_accumulate_at: TimeslotIndex::decode_fixed(input, 4)?,
            parent_service_id: ServiceId::decode_fixed(input, 4)?,
        })
    }
}

impl AccountMetadata {
    /// Get the account threshold balance (t), saturating at `2^64 − 1`
    pub fn threshold_balance(&self) -> Balance {
        Balance::try_from(self.threshold_balance_unbounded()).unwrap_or(Balance::MAX)
    }

    /// Computes the threshold balance `a_t` as a natural number, which reaches `2^64` for an octets footprint near `2^64`.
    /// Used to compare with `footprint_backing_balance`, which may cover such a value.
    pub fn threshold_balance_unbounded(&self) -> u128 {
        (u128::from(MIN_BASIC_BALANCE)
            + u128::from(MIN_BALANCE_PER_ITEM) * u128::from(self.items_footprint)
            + u128::from(MIN_BALANCE_PER_OCTET) * u128::from(self.octets_footprint))
        .saturating_sub(u128::from(self.gratis_storage_offset))
    }

    /// Computes the balance `b + x` that must cover the threshold balance `a_t`, which may reach `2^64`.
    pub fn footprint_backing_balance(&self) -> u128 {
        u128::from(self.balance) + u128::from(self.supervisor_balance)
    }

    /// Calculates the state delta of the storage footprints caused by replacing `prev_entry`
    /// with the `new_entry` in the account storages.
    pub fn calculate_storage_usage_delta<T>(
        prev_entry: Option<&T>,
        new_entry: Option<&T>,
    ) -> Option<StorageUsageDelta>
    where
        T: StorageFootprint,
    {
        match (prev_entry, new_entry) {
            (Some(prev), None) => {
                // Case 1: Removing the existing storage or lookups entry
                Some(StorageUsageDelta::new(
                    -1,
                    -(prev.storage_octets_usage() as i64),
                ))
            }
            (Some(prev), Some(new)) => {
                // Case 2: Updating the existing storage or lookups entry
                Some(StorageUsageDelta::new(
                    0,
                    new.storage_octets_usage() as i64 - prev.storage_octets_usage() as i64,
                ))
            }
            (None, None) => {
                // Case 3: Attempted to delete a storage or lookups entry that doesn't exist.
                None
            }
            (None, Some(new)) => {
                // Case 4: Adding a new storage or lookups entry
                Some(StorageUsageDelta::new(1, new.storage_octets_usage() as i64))
            }
        }
    }

    /// Simulates mutating account storages to get the unbounded threshold balance required after the mutation.
    /// Used to evaluate validity of such mutation in host functions that update the account storages.
    ///
    /// Returns `None` when the mutation takes the items footprint to `2^32` or more, or the octets footprint to `2^64` or more.
    pub fn simulate_threshold_balance_after_mutation(
        &self,
        storage_usage_delta: Option<StorageUsageDelta>,
        lookups_usage_delta: Option<StorageUsageDelta>,
    ) -> Option<u128> {
        let footprint_delta = AccountFootprintDelta::from(AccountStorageUsageDelta {
            storage_delta: storage_usage_delta.unwrap_or_default(),
            lookups_delta: lookups_usage_delta.unwrap_or_default(),
        });
        // Sums in a wider type, saturating at 0 as `update_footprints` does
        let items_footprint = (i64::from(self.items_footprint)
            + i64::from(footprint_delta.storage_delta.items_footprint_delta)
            + i64::from(footprint_delta.lookups_delta.items_footprint_delta))
        .max(0);
        let octets_footprint = (i128::from(self.octets_footprint)
            + i128::from(footprint_delta.storage_delta.octets_footprint_delta)
            + i128::from(footprint_delta.lookups_delta.octets_footprint_delta))
        .max(0);
        let simulated = Self {
            items_footprint: u32::try_from(items_footprint).ok()?,
            octets_footprint: u64::try_from(octets_footprint).ok()?,
            ..self.clone()
        };
        Some(simulated.threshold_balance_unbounded())
    }

    pub const fn get_initial_threshold_balance(
        code_lookup_len: u32,
        gratis_storage_offset: Balance,
    ) -> Balance {
        (MIN_BASIC_BALANCE
            + MIN_BALANCE_PER_ITEM * 2
            + MIN_BALANCE_PER_OCTET * (code_lookup_len as Balance + 81))
            .saturating_sub(gratis_storage_offset)
    }

    fn apply_items_footprint_delta(footprint: &mut u32, delta: i32) {
        if delta < 0 {
            *footprint = footprint.saturating_sub(delta.unsigned_abs());
        } else {
            *footprint = footprint.saturating_add(delta as u32);
        }
    }

    fn apply_octets_footprint_delta(footprint: &mut u64, delta: i64) {
        if delta < 0 {
            *footprint = footprint.saturating_sub(delta.unsigned_abs());
        } else {
            *footprint = footprint.saturating_add(delta as u64);
        }
    }

    /// Updates service account storage footprints and returns a boolean flag
    /// to indicate whether footprints are updated.
    pub fn update_footprints(&mut self, delta: AccountFootprintDelta) -> bool {
        if delta.has_delta() {
            Self::apply_items_footprint_delta(
                &mut self.items_footprint,
                delta.storage_delta.items_footprint_delta,
            );
            Self::apply_octets_footprint_delta(
                &mut self.octets_footprint,
                delta.storage_delta.octets_footprint_delta,
            );
            Self::apply_items_footprint_delta(
                &mut self.items_footprint,
                delta.lookups_delta.items_footprint_delta,
            );
            Self::apply_octets_footprint_delta(
                &mut self.octets_footprint,
                delta.lookups_delta.octets_footprint_delta,
            );
            true
        } else {
            false
        }
    }

    /// Used by the PVM `host_info` execution.
    pub fn encode_for_info_hostcall(&self) -> Result<Vec<u8>, JamCodecError> {
        let mut buf = vec![];
        self.code_hash.encode_to(&mut buf)?; // c
        self.supervisor_service_id.encode_to_fixed(&mut buf, 4)?; // u
        self.supervisor_created_at.encode_to_fixed(&mut buf, 4)?; // d
        self.balance.encode_to_fixed(&mut buf, 8)?; // b
        self.supervisor_balance.encode_to_fixed(&mut buf, 8)?; // x
        self.threshold_balance().encode_to_fixed(&mut buf, 8)?; // t
        self.gas_limit_accumulate.encode_to_fixed(&mut buf, 8)?; // g
        self.gas_limit_on_transfer.encode_to_fixed(&mut buf, 8)?; // m
        self.octets_footprint.encode_to_fixed(&mut buf, 8)?; // o
        self.items_footprint.encode_to_fixed(&mut buf, 4)?; // i
        self.gratis_storage_offset.encode_to_fixed(&mut buf, 8)?; // f
        self.created_at.encode_to_fixed(&mut buf, 4)?; // r
        self.last_accumulate_at.encode_to_fixed(&mut buf, 4)?; // a
        self.parent_service_id.encode_to_fixed(&mut buf, 4)?; // p
        Ok(buf)
    }
}

/// Represents storage entry types that are used for metering storage usage footprint.
pub trait StorageFootprint {
    fn storage_octets_usage(&self) -> usize;
}

/// A marker trait for types that represent account state components used in PVM invocation contexts.
///
/// This is used to group types that are part of an account's state and are eligible for
/// manipulation or evaluation in a sandboxed PVM host-call execution context.
pub trait AccountPartialState {}
impl AccountPartialState for AccountMetadata {}
impl AccountPartialState for AccountStorageEntryExt {}
impl AccountPartialState for AccountPreimagesEntry {}
impl AccountPartialState for AccountLookupsEntryExt {}

#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct AccountStorageEntry {
    pub value: Octets,
}
impl_account_state_component!(AccountStorageEntry, AccountStorageEntry);

impl JamEncode for AccountStorageEntry {
    fn size_hint(&self) -> usize {
        self.value.len()
    }

    fn encode_to<T: JamOutput>(&self, dest: &mut T) -> Result<(), JamCodecError> {
        self.value.encode_to_fixed(dest, self.value.len())
    }
}

impl JamDecode for AccountStorageEntry {
    fn decode<I: JamInput>(input: &mut I) -> Result<Self, JamCodecError>
    where
        Self: Sized,
    {
        // Note: `AccountStorageEntry` should always read the entire input buffer.
        let len = input.remaining_len();
        let value = Octets::decode_fixed(input, len)?;
        Ok(AccountStorageEntry { value })
    }
}

impl AccountStorageEntry {
    pub fn new(value: Octets) -> Self {
        Self { value }
    }
}

/// An extended type of `AccountStorageEntry` that includes additional metadata about the storage
/// key size in octets. This is useful for tracking storage usage and calculating threshold balance
/// of an account. This is NOT serialized as part of the global state.
#[derive(Clone)]
pub struct AccountStorageEntryExt {
    pub key_length: usize,
    pub entry: AccountStorageEntry,
}

impl Deref for AccountStorageEntryExt {
    type Target = AccountStorageEntry;

    fn deref(&self) -> &Self::Target {
        &self.entry
    }
}

impl DerefMut for AccountStorageEntryExt {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.entry
    }
}

impl StorageFootprint for AccountStorageEntryExt {
    fn storage_octets_usage(&self) -> usize {
        self.key_length + self.entry.value.len()
    }
}

impl AccountStorageEntryExt {
    pub fn from_entry(key: &StorageKey, entry: AccountStorageEntry) -> Self {
        Self {
            key_length: key.len(),
            entry,
        }
    }

    pub fn into_entry(self) -> AccountStorageEntry {
        self.entry
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccountPreimagesEntry {
    pub value: Octets,
}
impl_account_state_component!(AccountPreimagesEntry, AccountPreimagesEntry);

impl JamEncode for AccountPreimagesEntry {
    fn size_hint(&self) -> usize {
        self.value.len()
    }

    fn encode_to<T: JamOutput>(&self, dest: &mut T) -> Result<(), JamCodecError> {
        self.value.encode_to_fixed(dest, self.value.len())
    }
}

impl JamDecode for AccountPreimagesEntry {
    fn decode<I: JamInput>(input: &mut I) -> Result<Self, JamCodecError>
    where
        Self: Sized,
    {
        // Note: `AccountPreimagesEntry` should always read the entire input buffer.
        let len = input.remaining_len();
        let value = Octets::decode_fixed(input, len)?;
        Ok(AccountPreimagesEntry { value })
    }
}

impl AccountPreimagesEntry {
    pub fn new(value: Octets) -> Self {
        Self { value }
    }
}

pub type AccountLookupsEntryTimeslots = LimitedVec<Timeslot, 3>;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccountLookupsEntry {
    pub value: AccountLookupsEntryTimeslots,
}
impl_account_state_component!(AccountLookupsEntry, AccountLookupsEntry);

impl JamEncode for AccountLookupsEntry {
    fn size_hint(&self) -> usize {
        self.value.len().size_hint() + 4 * self.value.len()
    }

    fn encode_to<T: JamOutput>(&self, dest: &mut T) -> Result<(), JamCodecError> {
        self.value.len().encode_to(dest)?;
        for timeslot in &self.value {
            timeslot.encode_to_fixed(dest, 4)?;
        }
        Ok(())
    }
}

impl JamDecode for AccountLookupsEntry {
    fn decode<I: JamInput>(input: &mut I) -> Result<Self, JamCodecError>
    where
        Self: Sized,
    {
        Ok(Self {
            value: AccountLookupsEntryTimeslots::decode(input)?,
        })
    }
}

impl AccountLookupsEntry {
    pub fn new(value: LimitedVec<Timeslot, 3>) -> Self {
        Self { value }
    }

    pub fn timeslots_length(&self) -> usize {
        self.value.len()
    }
}

/// An extended type of `AccountLookupsEntry` that includes additional metadata about the preimage
/// entry size in octets. This is useful for tracking storage usage and calculating threshold balance
/// of an account. This is NOT serialized as part of the global state.
#[derive(Clone, Debug, PartialEq)]
pub struct AccountLookupsEntryExt {
    /// Length of the preimage data, which is also part of the lookups key
    pub preimage_length: u32,
    pub entry: AccountLookupsEntry,
}

impl Deref for AccountLookupsEntryExt {
    type Target = AccountLookupsEntry;

    fn deref(&self) -> &Self::Target {
        &self.entry
    }
}

impl DerefMut for AccountLookupsEntryExt {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.entry
    }
}

impl StorageFootprint for AccountLookupsEntryExt {
    fn storage_octets_usage(&self) -> usize {
        self.preimage_length as usize
    }
}

impl AccountLookupsEntryExt {
    pub fn from_entry(key: LookupsKey, entry: AccountLookupsEntry) -> Self {
        Self {
            preimage_length: key.1,
            entry,
        }
    }

    pub fn into_entry(self) -> AccountLookupsEntry {
        self.entry
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    /// Builds account metadata whose fields all hold distinct octets.
    fn account_metadata_with_distinct_octets() -> AccountMetadata {
        AccountMetadata {
            version: 0x00,
            code_hash: CodeHash::new([0x01; 32]),
            supervisor_service_id: 0x02020202,
            supervisor_created_at: 0x03030303,
            balance: 0x0404040404040404,
            supervisor_balance: 0x0505050505050505,
            gas_limit_accumulate: 0x0606060606060606,
            gas_limit_on_transfer: 0x0707070707070707,
            octets_footprint: 0x0808080808080808,
            gratis_storage_offset: 0x0909090909090909,
            items_footprint: 0x0a0a0a0a,
            created_at: 0x0b0b0b0b,
            last_accumulate_at: 0x0c0c0c0c,
            parent_service_id: 0x0d0d0d0d,
        }
    }

    /// Concatenates runs of a repeated octet, each given as the octet and its count.
    fn octet_runs(runs: &[(u8, usize)]) -> Vec<u8> {
        runs.iter()
            .flat_map(|&(octet, count)| vec![octet; count])
            .collect()
    }

    #[test]
    fn test_account_metadata_state_encoding() -> Result<(), Box<dyn Error>> {
        let metadata = account_metadata_with_distinct_octets();

        let encoded = metadata.encode()?;

        assert_eq!(
            encoded,
            octet_runs(&[
                (0x00, 1),
                (0x01, 32),
                (0x02, 4),
                (0x03, 4),
                (0x04, 8),
                (0x05, 8),
                (0x06, 8),
                (0x07, 8),
                (0x08, 8),
                (0x09, 8),
                (0x0a, 4),
                (0x0b, 4),
                (0x0c, 4),
                (0x0d, 4),
            ])
        );
        assert_eq!(metadata.size_hint(), encoded.len());
        assert_eq!(AccountMetadata::decode(&mut encoded.as_slice())?, metadata);
        Ok(())
    }

    #[test]
    fn test_account_metadata_decode_rejects_non_zero_version() -> Result<(), Box<dyn Error>> {
        let mut encoded = account_metadata_with_distinct_octets().encode()?;
        encoded[0] = 1;
        assert!(matches!(
            AccountMetadata::decode(&mut encoded.as_slice()),
            Err(JamCodecError::InputError(_))
        ));
        Ok(())
    }

    #[test]
    fn test_account_metadata_info_hostcall_encoding() -> Result<(), Box<dyn Error>> {
        let metadata = account_metadata_with_distinct_octets();

        let encoded = metadata.encode_for_info_hostcall()?;

        assert_eq!(
            encoded,
            octet_runs(&[
                (0x01, 32),
                (0x02, 4),
                (0x03, 4),
                (0x04, 8),
                (0x05, 8),
                // `t` is 0, since the gratis storage offset exceeds the deposits of the footprint
                (0x00, 8),
                (0x06, 8),
                (0x07, 8),
                (0x08, 8),
                (0x0a, 4),
                (0x09, 8),
                (0x0b, 4),
                (0x0c, 4),
                (0x0d, 4),
            ])
        );
        Ok(())
    }

    #[test]
    fn test_account_lookups_entry_decode_more_than_3_timeslots_returns_error(
    ) -> Result<(), Box<dyn Error>> {
        let length_2_pow_50 = (1usize << 50).encode()?;
        assert!(matches!(
            AccountLookupsEntry::decode(&mut length_2_pow_50.as_slice()),
            Err(JamCodecError::InvalidSize(_))
        ));
        Ok(())
    }
}

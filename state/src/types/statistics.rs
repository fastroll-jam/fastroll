use crate::{
    impl_simple_state_component,
    state_utils::{SimpleStateComponent, StateComponent, StateEntryType, StateKeyConstant},
};
use fr_block::types::extrinsics::preimages::PreimagesXtEntry;
use fr_codec::{decode_dictionary, prelude::*};
use fr_common::{
    workloads::RefineStats, CoreIndex, ServiceId, UnsignedGas, ValidatorIndex, CORE_COUNT,
    MAX_VALIDATOR_COUNT,
};
use fr_limited_vec::{FixedVec, LimitedVec, LimitedVecError};
use fr_pvm_types::stats::AccumulateStats;
use std::{
    collections::BTreeMap,
    fmt::{Display, Formatter},
    ops::{Deref, DerefMut},
};

/// The on-chain activity statistics for validators, cores and services.
/// Validator statistics is tracked in a per-epoch basis, whereas cores and services statistics is
/// tracked in a per-block basis.
///
/// Represents `π` of the GP.
#[derive(Clone, Debug, Default, PartialEq, Eq, JamEncode, JamDecode)]
pub struct OnChainStatistics {
    pub validator_stats: ValidatorStats,
    /// `π_C`: Per-block core statistics.
    pub core_stats: CoreStats,
    /// `π_S`: Per-block service statistics.
    pub service_stats: ServiceStats,
}
impl_simple_state_component!(OnChainStatistics, OnChainStatistics);

impl Display for OnChainStatistics {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "OnChainStatistics {{")?;
        writeln!(f, "validator_stats: {}", self.validator_stats)?;
        writeln!(f, "core_stats: {}", self.core_stats)?;
        writeln!(f, "service_stats: {}", self.service_stats)?;
        write!(f, "}}")
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, JamEncode, JamDecode)]
pub struct ValidatorStatsEntry {
    /// `b`: The number of blocks produced by the validator.
    pub blocks_produced_count: u32,
    /// `t`: The number of tickets introduced by the validator.
    pub tickets_count: u32,
    /// `p`: The number of preimages introduced by the validator.
    pub preimages_count: u32,
    /// `d`: The total number of octets across all preimages introduced by the validator, which may exceed `2^32` within an epoch.
    pub preimage_data_octets_count: u64,
    /// `g`: The number of reports guaranteed by the validator.
    pub guarantees_count: u32,
    /// `a`: The number of availability assurances made by the validator.
    pub assurances_count: u32,
}

impl Display for ValidatorStatsEntry {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "\t{{")?;
        writeln!(f, "\t  blocks_count: {}", self.blocks_produced_count)?;
        writeln!(f, "\t  tickets_count: {}", self.tickets_count)?;
        writeln!(f, "\t  preimages_count: {}", self.preimages_count)?;
        writeln!(
            f,
            "\t  preimage_octets: {}",
            self.preimage_data_octets_count
        )?;
        writeln!(f, "\t  guarantees_count: {}", self.guarantees_count)?;
        writeln!(f, "\t  assurances_count: {}", self.assurances_count)?;
        write!(f, "\t}}")
    }
}

pub type ValidatorStatsEntries = LimitedVec<ValidatorStatsEntry, MAX_VALIDATOR_COUNT>;

/// Holds statistics for all validator activities during a single epoch, one entry per validator of the set.
/// Each entry tracks activities such as block production, ticket introduction, and assurances.
///
/// This structure is used both to accumulate statistics for the current epoch
/// and to store completed statistics for the previous epoch.
#[derive(Clone, Debug, Default, PartialEq, Eq, JamEncode, JamDecode)]
pub struct EpochValidatorStats {
    items: ValidatorStatsEntries,
}

impl Display for EpochValidatorStats {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "[")?;
        for entry in self.items.iter() {
            writeln!(f, "{},", entry)?;
        }
        write!(f, "]")
    }
}

impl Deref for EpochValidatorStats {
    type Target = [ValidatorStatsEntry];

    fn deref(&self) -> &Self::Target {
        self.items.as_ref()
    }
}

impl DerefMut for EpochValidatorStats {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.items.as_mut()
    }
}

impl EpochValidatorStats {
    pub fn new(items: ValidatorStatsEntries) -> Self {
        Self { items }
    }

    /// Creates zeroed statistics for a validator set of `validator_count` validators.
    /// Fails when `validator_count` exceeds `MAX_VALIDATOR_COUNT`.
    pub fn zeroed(validator_count: usize) -> Result<Self, LimitedVecError> {
        let entries = vec![ValidatorStatsEntry::default(); validator_count];
        Ok(Self::new(ValidatorStatsEntries::try_from(entries)?))
    }

    pub fn validator_stats(&self, validator_index: ValidatorIndex) -> &ValidatorStatsEntry {
        &self.items[validator_index as usize]
    }

    pub fn validator_stats_mut(
        &mut self,
        validator_index: ValidatorIndex,
    ) -> &mut ValidatorStatsEntry {
        &mut self.items[validator_index as usize]
    }
}

/// The validator activities statistics recorded on-chain, on a per-epoch basis.
///
/// It maintains two records:
/// - `curr` (`π_V`): Accumulates statistics for the current epoch.
/// - `prev` (`π_L`): Stores the statistics from the previous epoch.
#[derive(Clone, Debug, Default, PartialEq, Eq, JamEncode, JamDecode)]
pub struct ValidatorStats {
    pub curr: EpochValidatorStats,
    pub prev: EpochValidatorStats,
}

impl Display for ValidatorStats {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "{{")?;
        writeln!(f, "curr: {}", self.curr)?;
        writeln!(f, "prev: {}", self.prev)?;
        write!(f, "}}")
    }
}

impl ValidatorStats {
    pub fn current_epoch_stats(&self) -> &EpochValidatorStats {
        &self.curr
    }

    pub fn current_epoch_stats_mut(&mut self) -> &mut EpochValidatorStats {
        &mut self.curr
    }

    pub fn current_epoch_validator_stats_mut(
        &mut self,
        validator_index: ValidatorIndex,
    ) -> &mut ValidatorStatsEntry {
        self.current_epoch_stats_mut()
            .validator_stats_mut(validator_index)
    }

    pub fn previous_epoch_stats(&self) -> &EpochValidatorStats {
        &self.prev
    }

    pub fn replace_previous_epoch_stats(&mut self, new_epoch_stats: EpochValidatorStats) {
        self.prev = new_epoch_stats
    }

    /// Resets `π_V` to zeroed entries for a validator set of `validator_count` validators, e.g. `|κ'|` on a new epoch.
    pub fn clear_current_epoch_stats(
        &mut self,
        validator_count: usize,
    ) -> Result<(), LimitedVecError> {
        self.curr = EpochValidatorStats::zeroed(validator_count)?;
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, JamEncode, JamDecode)]
pub struct CoreStatsEntry {
    /// `d`: The size of items placed in the Audit DA and the Import DA by available work reports in the core.
    pub da_items_size: u32,
    /// `p`: The number of assurers who attested availability for a work report in the core.
    pub assurers_count: u16,
    /// `i`: The number of imported segments in the core.
    pub imports_count: u16,
    /// `x`: The number of extrinsics items used in the core.
    pub extrinsics_count: u16,
    /// `z`: The total size of extrinsics used in the core, in octets.
    pub extrinsics_octets: u32,
    /// `e`: The number of exported segments in the core.
    pub exports_count: u16,
    /// `l`: Auditable work bundle length.
    pub work_bundle_length: u32,
    /// `u`: The actual amount of gas used during refinement in the core.
    pub refine_gas_used: UnsignedGas,
}

impl Display for CoreStatsEntry {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "\t{{")?;
        writeln!(f, "\t  data_items_size: {}", self.da_items_size)?;
        writeln!(f, "\t  assurers: {}", self.assurers_count)?;
        writeln!(f, "\t  imports: {}", self.imports_count)?;
        writeln!(f, "\t  xt_count: {}", self.extrinsics_count)?;
        writeln!(f, "\t  xt_octets: {}", self.extrinsics_octets)?;
        writeln!(f, "\t  exports: {}", self.exports_count)?;
        writeln!(f, "\t  bundle_length: {}", self.work_bundle_length)?;
        writeln!(f, "\t  refine_gas_used: {}", self.refine_gas_used)?;
        write!(f, "\t}}")
    }
}

impl CoreStatsEntry {
    pub fn accumulate_refine_stats(&mut self, refine_stats: &RefineStats) {
        self.imports_count += refine_stats.imports_count;
        self.extrinsics_count += refine_stats.extrinsics_count;
        self.extrinsics_octets += refine_stats.extrinsics_octets;
        self.exports_count += refine_stats.exports_count;
        self.refine_gas_used += refine_stats.refine_gas_used;
    }
}

pub type CoreStatsEntries = FixedVec<CoreStatsEntry, CORE_COUNT>;

/// The core activities statistics recorded on-chain, on a per-block basis.
#[derive(Clone, Debug, Default, PartialEq, Eq, JamEncode, JamDecode)]
pub struct CoreStats(pub CoreStatsEntries);

impl Display for CoreStats {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "[")?;
        for entry in self.0.iter() {
            writeln!(f, "{}", entry)?;
        }
        write!(f, "]")
    }
}

impl CoreStats {
    pub fn core_stats_entry_mut(&mut self, core_index: CoreIndex) -> &mut CoreStatsEntry {
        &mut self.0[core_index as usize]
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, JamEncode, JamDecode)]
pub struct ServiceStatsEntry {
    /// `p.0`: The number of preimage extrinsics introduced in the block, requested by the service.
    pub preimage_xts_count: u16,
    /// `p.1`: The total size of preimage extrinsics introduced in the block, requested by the service.
    pub preimage_blob_size: u32,
    /// `r.0`: The number of work digests associated with the service.
    pub work_digests_count: u32,
    /// `r.1`: The actual amount of gas used during refinement of the service.
    pub refine_gas_used: UnsignedGas,
    /// `i`: The number of imported segments by the service.
    pub imports_count: u32,
    /// `x`: The number of extrinsics items used by the service.
    pub extrinsics_count: u32,
    /// `z`: The total size of extrinsics used by the service, in octets.
    /// Up to `C` reports of `W_I` octets each may count toward one service, which exceeds `2^32` in the full spec.
    pub extrinsics_octets: u64,
    /// `e`: The number of exported segments by the service.
    pub exports_count: u32,
    /// `a.0`: The number of accumulated work-digests in the block by the service.
    pub accumulate_digests_count: u32,
    /// `a.1`: The number of deferred transfers to the service processed in the block.
    pub accumulate_transfers_count: u32,
    /// `a.2`: The total amount of gas used in the block by accumulation of the service.
    pub accumulate_gas_used: UnsignedGas,
}

impl Display for ServiceStatsEntry {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "{{")?;
        writeln!(f, "\t    preimage_xts_count: {}", self.preimage_xts_count)?;
        writeln!(f, "\t    preimage_blob_size: {}", self.preimage_blob_size)?;
        writeln!(f, "\t    digests: {}", self.work_digests_count)?;
        writeln!(f, "\t    refine_gas_used: {}", self.refine_gas_used)?;
        writeln!(f, "\t    imports: {}", self.imports_count)?;
        writeln!(f, "\t    xt_count: {}", self.extrinsics_count)?;
        writeln!(f, "\t    xt_octets: {}", self.extrinsics_octets)?;
        writeln!(f, "\t    exports: {}", self.exports_count)?;
        writeln!(
            f,
            "\t    accumulate_digests_count: {}",
            self.accumulate_digests_count
        )?;
        writeln!(
            f,
            "\t    accumulate_transfers_count: {}",
            self.accumulate_transfers_count
        )?;
        writeln!(f, "\t    accumulate_gas_used: {}", self.accumulate_gas_used)?;
        write!(f, "\t  }}")
    }
}

impl ServiceStatsEntry {
    pub fn accumulate_refine_stats(&mut self, refine_stats: &RefineStats) {
        self.work_digests_count += 1;
        self.refine_gas_used += refine_stats.refine_gas_used;
        self.imports_count += refine_stats.imports_count as u32;
        self.extrinsics_count += refine_stats.extrinsics_count as u32;
        self.extrinsics_octets += refine_stats.extrinsics_octets as u64;
        self.exports_count += refine_stats.exports_count as u32;
    }

    pub fn add_preimage_load(&mut self, preimage: &PreimagesXtEntry) {
        self.preimage_xts_count += 1;
        self.preimage_blob_size += preimage.preimage_data.len() as u32
    }
}

/// The service activities statistics recorded on-chain, on a per-block basis.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServiceStats(pub BTreeMap<ServiceId, ServiceStatsEntry>);

impl Display for ServiceStats {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "\t[")?;
        self.0.iter().for_each(|(s, e)| {
            writeln!(f, "\t  Service: {s}").unwrap();
            writeln!(f, "\t  Entry: {e}").unwrap();
        });
        write!(f, "\t]")
    }
}

// Implemented manually since the service ids take 4 octets, unlike the variable-length statistics.
impl JamEncode for ServiceStats {
    fn size_hint(&self) -> usize {
        // Sampling an entry to get the size hint of keys and values.
        if let Some((_key, sample_value)) = self.0.iter().next() {
            self.0.len().size_hint() + (4 + sample_value.size_hint()) * self.0.len()
        } else {
            1
        }
    }

    fn encode_to<T: JamOutput>(&self, dest: &mut T) -> Result<(), JamCodecError> {
        self.0.len().encode_to(dest)?;
        let mut keys_sorted: Vec<_> = self.0.keys().collect();
        keys_sorted.sort();

        for key in keys_sorted {
            key.encode_to_fixed(dest, 4)?;
            self.0
                .get(key)
                .ok_or(JamCodecError::EncodingError(
                    "ServiceStats missing entry".to_string(),
                ))?
                .encode_to(dest)?;
        }
        Ok(())
    }
}

impl JamDecode for ServiceStats {
    fn decode<T: JamInput>(input: &mut T) -> Result<Self, JamCodecError> {
        Ok(Self(decode_dictionary(input, |input| {
            Ok((
                ServiceId::decode_fixed(input, 4)?,
                ServiceStatsEntry::decode(input)?,
            ))
        })?))
    }
}

/// Records the accumulation statistics `I` as `a` of each service, leaving the other fields zero.
impl From<&AccumulateStats> for ServiceStats {
    fn from(accumulate_stats: &AccumulateStats) -> Self {
        Self(
            accumulate_stats
                .iter()
                .map(|(&service_id, stats_entry)| {
                    let service_stats_entry = ServiceStatsEntry {
                        accumulate_digests_count: stats_entry.digests_count,
                        accumulate_transfers_count: stats_entry.transfers_count,
                        accumulate_gas_used: stats_entry.gas_used,
                        ..Default::default()
                    };
                    (service_id, service_stats_entry)
                })
                .collect(),
        )
    }
}

impl ServiceStats {
    pub fn service_stats_entry_mut(&mut self, service_id: ServiceId) -> &mut ServiceStatsEntry {
        self.0.entry(service_id).or_default()
    }
}

#[cfg(test)]
mod validator_stats_tests {
    use super::*;
    use std::error::Error;

    #[test]
    fn test_encodes_each_field_as_variable_length_natural() -> Result<(), Box<dyn Error>> {
        let entry = ValidatorStatsEntry {
            blocks_produced_count: 1,
            tickets_count: 2,
            preimages_count: 3,
            preimage_data_octets_count: 1 << 32,
            guarantees_count: 5,
            assurances_count: 6,
        };

        let encoded = entry.encode()?;

        // `2^32` takes five octets, and each other field takes one.
        assert_eq!(encoded, [1, 2, 3, 0xf1, 0, 0, 0, 0, 5, 6]);
        assert_eq!(ValidatorStatsEntry::decode(&mut encoded.as_slice())?, entry);
        Ok(())
    }
}

#[cfg(test)]
mod service_stats_tests {
    use super::*;
    use fr_common::{chain_spec::ChainSpec, constants::MAX_PACKAGE_INPUT_SIZE};
    use std::error::Error;

    #[test]
    fn test_encodes_accumulation_stats_as_digests_transfers_gas() -> Result<(), Box<dyn Error>> {
        let entry = ServiceStatsEntry {
            accumulate_digests_count: 1,
            accumulate_transfers_count: 2,
            accumulate_gas_used: 3,
            ..Default::default()
        };

        let encoded = entry.encode()?;

        // Each field is compact-encoded into one octet, and `a = (N, T, G)` comes last.
        assert_eq!(encoded.len(), 11);
        assert_eq!(encoded[8..], [1, 2, 3]);
        assert_eq!(ServiceStatsEntry::decode(&mut encoded.as_slice())?, entry);
        Ok(())
    }

    #[test]
    fn test_decode_rejects_service_ids_not_ascending() -> Result<(), Box<dyn Error>> {
        // Service ids 2 then 1, and service id 2 twice
        let unordered_service_ids: [[ServiceId; 2]; 2] = [[2, 1], [2, 2]];
        for service_ids in unordered_service_ids {
            let mut encoded = service_ids.len().encode()?;
            for service_id in service_ids {
                encoded.extend(service_id.encode_fixed(4)?);
                encoded.extend(ServiceStatsEntry::default().encode()?);
            }
            assert!(matches!(
                ServiceStats::decode(&mut encoded.as_slice()),
                Err(JamCodecError::DictionaryKeysNotAscending { entry_index: 1 })
            ));
        }
        Ok(())
    }

    /// Checks that the sum of one `W_I` report per core of the full spec, all for one service, exceeds `2^32` without wrapping.
    #[test]
    fn test_sums_extrinsics_octets_of_full_spec_core_count_above_u32_range() {
        let refine_stats = RefineStats {
            extrinsics_octets: MAX_PACKAGE_INPUT_SIZE as u32,
            ..Default::default()
        };

        let mut entry = ServiceStatsEntry::default();
        for _ in 0..ChainSpec::FULL.core_count {
            entry.accumulate_refine_stats(&refine_stats);
        }

        assert_eq!(entry.extrinsics_octets, 4_702_853_760);
    }
}

use crate::{
    constants::{MAX_WORK_ITEMS_PER_PACKAGE, SEGMENT_SIZE},
    workloads::common::RefinementContext,
    AuthHash, CodeHash, CoreIndex, ErasureRoot, Hash32, Octets, SegmentRoot, ServiceId,
    UnsignedGas, WorkPackageHash,
};
use fr_codec::prelude::*;
use fr_limited_vec::LimitedVec;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::{Display, Formatter},
    ops::Deref,
};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AvailSpecs {
    /// `p`: Work package hash
    pub work_package_hash: WorkPackageHash,
    /// `l`: Auditable work bundle length
    pub work_bundle_length: u32,
    /// `u`: Erasure root of the work package
    pub erasure_root: ErasureRoot,
    /// `v`: Number of erasure-coded chunks, one per assuring validator
    pub erasure_shards: u16,
    /// `e`: Export segment root of the work package
    pub segment_root: SegmentRoot,
    /// `n`: Number of export segments
    pub segment_count: u16,
}

impl AvailSpecs {
    /// Computes the DA load of the work package for the core statistics, `l + W_G * ceil(65n/64)`.
    ///
    /// The export segments take `65/64` of their size with their paged proofs (e.g. 4 segments take 5 segments of space).
    pub fn da_load(&self) -> u32 {
        self.work_bundle_length
            + SEGMENT_SIZE as u32 * (65 * self.segment_count as u32).div_ceil(64)
    }
}

impl Display for AvailSpecs {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "AvailSpecs {{ wp_hash: {}, wp_bundle_len: {}, erasure_root: {}, erasure_shards: {}, \
             segment_root: {}, segment_count: {} }}",
            self.work_package_hash,
            self.work_bundle_length,
            self.erasure_root,
            self.erasure_shards,
            self.segment_root,
            self.segment_count,
        )
    }
}

impl JamEncode for AvailSpecs {
    fn size_hint(&self) -> usize {
        self.work_package_hash.size_hint()
            + 4
            + self.erasure_root.size_hint()
            + 2
            + self.segment_root.size_hint()
            + 2
    }

    fn encode_to<W: JamOutput>(&self, dest: &mut W) -> Result<(), JamCodecError> {
        self.work_package_hash.encode_to(dest)?;
        self.work_bundle_length.encode_to_fixed(dest, 4)?;
        self.erasure_root.encode_to(dest)?;
        self.erasure_shards.encode_to_fixed(dest, 2)?;
        self.segment_root.encode_to(dest)?;
        self.segment_count.encode_to_fixed(dest, 2)?;
        Ok(())
    }
}

impl JamDecode for AvailSpecs {
    fn decode<I: JamInput>(input: &mut I) -> Result<Self, JamCodecError> {
        Ok(Self {
            work_package_hash: WorkPackageHash::decode(input)?,
            work_bundle_length: u32::decode_fixed(input, 4)?,
            erasure_root: ErasureRoot::decode(input)?,
            erasure_shards: u16::decode_fixed(input, 2)?,
            segment_root: SegmentRoot::decode(input)?,
            segment_count: u16::decode_fixed(input, 2)?,
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, JamEncode, JamDecode)]
pub struct SegmentRootLookupTable {
    items: BTreeMap<WorkPackageHash, SegmentRoot>,
}

impl Display for SegmentRootLookupTable {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        if self.is_empty() {
            write!(f, "SegmentRootLookupTable: {{}}")?;
        } else {
            writeln!(f, "SegmentRootLookupTable: {{")?;
            for (k, v) in self.items.iter() {
                writeln!(f, "  {}: {}", k, v)?;
            }
            writeln!(f, "}}")?;
        }
        Ok(())
    }
}

impl Deref for SegmentRootLookupTable {
    type Target = BTreeMap<WorkPackageHash, SegmentRoot>;

    fn deref(&self) -> &Self::Target {
        &self.items
    }
}

impl SegmentRootLookupTable {
    pub fn new(items: BTreeMap<WorkPackageHash, SegmentRoot>) -> Self {
        Self { items }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, JamEncode, JamDecode)]
pub struct ReportedWorkPackage {
    /// `p` of `AvailSpec` from work report in `GuaranteesXt`
    pub work_package_hash: WorkPackageHash,
    /// `e` of `AvailSpec` from work report in `GuaranteesXt`
    pub segment_root: SegmentRoot,
}

impl Display for ReportedWorkPackage {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "\t\tpackage_hash: {}", self.work_package_hash)?;
        write!(f, "\t\tsegment_root: {}", self.segment_root)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkExecutionError {
    /// `∞`: Out of gas
    OutOfGas,
    /// `☇`: Panic on execution
    Panic,
    /// `⊚`: The reported number of exports made is invalid
    BadExports,
    /// `⊝`: The work output takes the auth trace and the blob results of the preceding work items past `WORK_REPORT_OUTPUT_SIZE_LIMIT`
    Oversize,
    /// `BAD`: Service code not available for lookup
    Bad,
    /// `BIG`: Code size exceeds `MAX_SERVICE_CODE_SIZE`
    Big,
}

impl JamEncode for WorkExecutionError {
    fn size_hint(&self) -> usize {
        1 // 1-byte succinct encoding
    }

    fn encode_to<T: JamOutput>(&self, dest: &mut T) -> Result<(), JamCodecError> {
        match self {
            WorkExecutionError::OutOfGas => 1u8.encode_to(dest),
            WorkExecutionError::Panic => 2u8.encode_to(dest),
            WorkExecutionError::BadExports => 3u8.encode_to(dest),
            WorkExecutionError::Oversize => 4u8.encode_to(dest),
            WorkExecutionError::Bad => 5u8.encode_to(dest),
            WorkExecutionError::Big => 6u8.encode_to(dest),
        }
    }
}

impl JamDecode for WorkExecutionError {
    fn decode<I: JamInput>(input: &mut I) -> Result<Self, JamCodecError> {
        match u8::decode(input)? {
            1 => Ok(WorkExecutionError::OutOfGas),
            2 => Ok(WorkExecutionError::Panic),
            3 => Ok(WorkExecutionError::BadExports),
            4 => Ok(WorkExecutionError::Oversize),
            5 => Ok(WorkExecutionError::Bad),
            6 => Ok(WorkExecutionError::Big),
            _ => Err(JamCodecError::InputError(
                "Invalid WorkExecutionError prefix".into(),
            )),
        }
    }
}

impl Display for WorkExecutionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkExecutionResult {
    Output(Octets),
    Error(WorkExecutionError),
}

impl Display for WorkExecutionResult {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Output(octets) => {
                write!(f, "{octets}")
            }
            Self::Error(err) => {
                write!(f, "{err:?}")
            }
        }
    }
}

impl JamEncode for WorkExecutionResult {
    fn size_hint(&self) -> usize {
        match self {
            WorkExecutionResult::Output(data) => {
                1 + data.size_hint() // with 1 byte prefix
            }
            WorkExecutionResult::Error(err) => err.size_hint(),
        }
    }

    fn encode_to<W: JamOutput>(&self, dest: &mut W) -> Result<(), JamCodecError> {
        match self {
            WorkExecutionResult::Output(data) => {
                0u8.encode_to(dest)?; // prefix (0) for Output
                data.encode_to(dest)?;
                Ok(())
            }
            WorkExecutionResult::Error(err) => err.encode_to(dest),
        }
    }
}

impl JamDecode for WorkExecutionResult {
    fn decode<I: JamInput>(input: &mut I) -> Result<Self, JamCodecError> {
        match u8::decode(input)? {
            0 => {
                let data = Octets::decode(input)?;
                Ok(WorkExecutionResult::Output(data))
            }
            1 => Ok(WorkExecutionResult::Error(WorkExecutionError::OutOfGas)),
            2 => Ok(WorkExecutionResult::Error(WorkExecutionError::Panic)),
            3 => Ok(WorkExecutionResult::Error(WorkExecutionError::BadExports)),
            4 => Ok(WorkExecutionResult::Error(WorkExecutionError::Oversize)),
            5 => Ok(WorkExecutionResult::Error(WorkExecutionError::Bad)),
            6 => Ok(WorkExecutionResult::Error(WorkExecutionError::Big)),
            _ => Err(JamCodecError::InputError(
                "Invalid WorkExecutionResult prefix".into(),
            )),
        }
    }
}

impl WorkExecutionResult {
    pub fn ok(output: Vec<u8>) -> Self {
        Self::Output(Octets::from_vec(output))
    }

    pub fn ok_empty() -> Self {
        Self::Output(Octets::default())
    }

    pub fn out_of_gas() -> Self {
        Self::Error(WorkExecutionError::OutOfGas)
    }

    pub fn panic() -> Self {
        Self::Error(WorkExecutionError::Panic)
    }

    pub fn wrong_exports_count() -> Self {
        Self::Error(WorkExecutionError::BadExports)
    }

    pub fn oversize() -> Self {
        Self::Error(WorkExecutionError::Oversize)
    }

    pub fn bad() -> Self {
        Self::Error(WorkExecutionError::Bad)
    }

    pub fn big() -> Self {
        Self::Error(WorkExecutionError::Big)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, JamEncode, JamDecode)]
pub struct RefineStats {
    /// `u`: The actual amount of gas used during refinement.
    pub refine_gas_used: UnsignedGas,
    /// `i`: The number of imported segments by the work item.
    pub imports_count: u16,
    /// `x`: The number of extrinsics items used by the work item.
    pub extrinsics_count: u16,
    /// `z`: The total size of extrinsics used by the work item, in octets.
    pub extrinsics_octets: u32,
    /// `e`: The number of exported segments by the work item.
    pub exports_count: u16,
}

impl Display for RefineStats {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "\t  {{")?;
        writeln!(f, "\t\trefine_gas_used: {}", self.refine_gas_used)?;
        writeln!(f, "\t\timports_count: {}", self.imports_count)?;
        writeln!(f, "\t\textrinsics_count: {}", self.extrinsics_count)?;
        writeln!(f, "\t\textrinsics_octets: {}", self.extrinsics_octets)?;
        writeln!(f, "\t\texports_count: {}", self.exports_count)?;
        write!(f, "\t  }}")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkDigest {
    /// `s`: Associated service id.
    pub service_id: ServiceId,
    /// `c`: Code hash of the service, at the time of reporting.
    pub service_code_hash: CodeHash,
    /// `y`: Hash of the associated work item payload.
    pub payload_hash: Hash32,
    /// `g`: A gas limit allocated to the work item's accumulation.
    pub accumulate_gas_limit: UnsignedGas,
    /// **`l`**: Output or error of the execution of the work item.
    pub refine_result: WorkExecutionResult,
    /// `u`, `i`, `x`, `z`, `e`: Statistics on gas usage and data referenced in the refinement process.
    pub refine_stats: RefineStats,
}

impl Display for WorkDigest {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "\t  WorkDigest {{")?;
        writeln!(f, "\t    service_idx: {}", self.service_id)?;
        writeln!(f, "\t    service_code_hash: {}", self.service_code_hash)?;
        writeln!(f, "\t    payload_hash: {}", self.payload_hash)?;
        writeln!(
            f,
            "\t    accumulate_gas_limit: {}",
            self.accumulate_gas_limit
        )?;
        writeln!(f, "\t    refine_result: {}", self.refine_result)?;
        writeln!(f, "\t    refine_stats: {}", self.refine_stats)?;
        write!(f, "\t  }}")
    }
}

impl JamEncode for WorkDigest {
    fn size_hint(&self) -> usize {
        4 + self.service_code_hash.size_hint()
            + self.payload_hash.size_hint()
            + 8
            + self.refine_result.size_hint()
            + self.refine_stats.size_hint()
    }

    fn encode_to<T: JamOutput>(&self, dest: &mut T) -> Result<(), JamCodecError> {
        self.service_id.encode_to_fixed(dest, 4)?;
        self.service_code_hash.encode_to(dest)?;
        self.payload_hash.encode_to(dest)?;
        self.accumulate_gas_limit.encode_to_fixed(dest, 8)?;
        self.refine_result.encode_to(dest)?;
        self.refine_stats.encode_to(dest)?;
        Ok(())
    }
}

impl JamDecode for WorkDigest {
    fn decode<I: JamInput>(input: &mut I) -> Result<Self, JamCodecError>
    where
        Self: Sized,
    {
        Ok(Self {
            service_id: ServiceId::decode_fixed(input, 4)?,
            service_code_hash: CodeHash::decode(input)?,
            payload_hash: Hash32::decode(input)?,
            accumulate_gas_limit: UnsignedGas::decode_fixed(input, 8)?,
            refine_result: WorkExecutionResult::decode(input)?,
            refine_stats: RefineStats::decode(input)?,
        })
    }
}

impl WorkDigest {
    fn output_bytes(&self) -> usize {
        match &self.refine_result {
            WorkExecutionResult::Output(bytes) => bytes.len(),
            WorkExecutionResult::Error(_) => 0,
        }
    }
}

pub type WorkDigests = LimitedVec<WorkDigest, MAX_WORK_ITEMS_PER_PACKAGE>;

/// Represents a work report generated from refinement of a work package,
/// to be integrated into the on-chain state via the accumulation process.
///
/// In Report (Guarantees) extrinsics, work reports must be ordered by core index in ascending order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkReport {
    /// **`s`**: Work package availability specification
    pub specs: AvailSpecs,
    /// **`c`**: Refinement context
    pub refinement_context: RefinementContext,
    /// `c`: Core index on which the work is done
    pub core_index: CoreIndex,
    /// `a`: Authorizer hash
    pub authorizer_hash: AuthHash,
    /// `g`: The amount of gas used in `is_authorized` invocation, prior to the refinement.
    pub auth_gas_used: UnsignedGas,
    /// **`t`**: Authorization trace
    pub auth_trace: Octets,
    /// **`l`**: Segment-root lookup dictionary, up to 8 items
    pub segment_roots_lookup: SegmentRootLookupTable,
    /// **`d`**: Work digests
    pub digests: WorkDigests,
}

impl Display for WorkReport {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "  specs: {}", self.specs)?;
        writeln!(f, "  refine_ctx: {}", self.refinement_context)?;
        writeln!(f, "  core_index: {}", self.core_index)?;
        writeln!(f, "  auth_hash: {}", self.authorizer_hash)?;
        writeln!(f, "  auth_gas_used: {}", self.auth_gas_used)?;
        writeln!(f, "  auth_trace: {}", self.auth_trace)?;
        writeln!(f, "  sr_lookup: {}", self.segment_roots_lookup)?;
        if self.digests.is_empty() {
            writeln!(f, "  digests: []")?;
            return Ok(());
        }
        writeln!(f, "  digests: [")?;
        for digest in self.digests.iter() {
            writeln!(f, "{},", digest)?;
        }
        write!(f, "  ]")
    }
}

impl JamEncode for WorkReport {
    fn size_hint(&self) -> usize {
        self.specs.size_hint()
            + self.refinement_context.size_hint()
            + self.core_index.size_hint()
            + self.authorizer_hash.size_hint()
            + self.auth_gas_used.size_hint()
            + self.auth_trace.size_hint()
            + self.segment_roots_lookup.size_hint()
            + self.digests.size_hint()
    }

    fn encode_to<T: JamOutput>(&self, dest: &mut T) -> Result<(), JamCodecError> {
        self.specs.encode_to(dest)?;
        self.refinement_context.encode_to(dest)?;
        self.core_index.encode_to(dest)?;
        self.authorizer_hash.encode_to(dest)?;
        self.auth_gas_used.encode_to(dest)?;
        self.auth_trace.encode_to(dest)?;
        self.segment_roots_lookup.encode_to(dest)?;
        self.digests.encode_to(dest)?;
        Ok(())
    }
}

impl JamDecode for WorkReport {
    fn decode<I: JamInput>(input: &mut I) -> Result<Self, JamCodecError>
    where
        Self: Sized,
    {
        Ok(Self {
            specs: AvailSpecs::decode(input)?,
            refinement_context: RefinementContext::decode(input)?,
            core_index: CoreIndex::decode(input)?,
            authorizer_hash: AuthHash::decode(input)?,
            auth_gas_used: UnsignedGas::decode(input)?,
            auth_trace: Octets::decode(input)?,
            segment_roots_lookup: SegmentRootLookupTable::decode(input)?,
            digests: WorkDigests::decode(input)?,
        })
    }
}

impl WorkReport {
    pub fn prerequisites(&self) -> &BTreeSet<WorkPackageHash> {
        &self.refinement_context.prerequisite_work_packages
    }

    pub fn work_package_hash(&self) -> &WorkPackageHash {
        &self.specs.work_package_hash
    }

    pub fn segment_root(&self) -> &SegmentRoot {
        &self.specs.segment_root
    }

    pub fn digests(&self) -> &[WorkDigest] {
        self.digests.as_ref()
    }

    pub fn total_output_size(&self) -> usize {
        self.auth_trace.len()
            + self
                .digests
                .iter()
                .map(|wd| wd.output_bytes())
                .sum::<usize>()
    }

    pub fn total_accumulation_gas_allotted(&self) -> UnsignedGas {
        self.digests
            .iter()
            .try_fold(0u64, |acc, wd| acc.checked_add(wd.accumulate_gas_limit))
            .unwrap_or(UnsignedGas::MAX)
    }

    /// Sums the refine gas used of the digests, saturating at `UnsignedGas::MAX` on overflow.
    pub fn total_refine_gas_used(&self) -> UnsignedGas {
        self.digests
            .iter()
            .try_fold(0u64, |acc, wd| {
                acc.checked_add(wd.refine_stats.refine_gas_used)
            })
            .unwrap_or(UnsignedGas::MAX)
    }

    pub fn extract_exports_manifest(&self) -> ReportedWorkPackage {
        ReportedWorkPackage {
            work_package_hash: self.specs.work_package_hash.clone(),
            segment_root: self.specs.segment_root.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_da_load_rounds_up_segments_with_paged_proofs() {
        let specs = |segment_count| AvailSpecs {
            work_bundle_length: 1000,
            segment_count,
            ..Default::default()
        };
        assert_eq!(specs(0).da_load(), 1000);
        // `⌈65·4/64⌉ = 5`, not `65·⌈4/64⌉ = 65`
        assert_eq!(specs(4).da_load(), 1000 + 5 * SEGMENT_SIZE as u32);
        assert_eq!(specs(64).da_load(), 1000 + 65 * SEGMENT_SIZE as u32);
    }
}

use crate::{
    error::PVMInvokeError,
    is_authorized::{IsAuthorizedInvocation, IsAuthorizedResult},
    refine::{
        auditable_bundle::{
            build_auditable_bundle, construct_extrinsic_data_info_map, construct_import_segments,
        },
        avail_spec::build_avail_specs,
        RefineInvocation, RefineResult,
    },
};
use fr_common::{
    workloads::{
        RefineStats, SegmentRootLookupTable, WorkDigest, WorkDigests, WorkExecutionResult,
        WorkItem, WorkPackage, WorkPackageId, WorkReport,
    },
    AuthHash, CoreIndex, UnsignedGas, MAX_REPORT_DEPENDENCIES, WORK_REPORT_OUTPUT_SIZE_LIMIT,
};
use fr_crypto::{hash, Blake2b256};
use fr_pvm_types::{
    common::ExportDataSegment,
    invoke_args::{IsAuthorizedInvokeArgs, RefineInvokeArgs},
};
use fr_state::manager::StateManager;
use std::sync::Arc;

/// Converts a work item and its associated execution result into a work digest.
fn work_item_to_digest(
    item: &WorkItem,
    result: WorkExecutionResult,
    refine_gas_used: UnsignedGas,
) -> Result<WorkDigest, PVMInvokeError> {
    Ok(WorkDigest {
        service_id: item.service_id,
        service_code_hash: item.service_code_hash.clone(),
        payload_hash: hash::<Blake2b256>(item.payload_blob.as_slice())?,
        accumulate_gas_limit: item.accumulate_gas_limit,
        refine_result: result,
        refine_stats: RefineStats {
            refine_gas_used,
            imports_count: item.import_segment_ids.len() as u16,
            extrinsics_count: item.extrinsic_data_info.len() as u16,
            extrinsics_octets: item
                .extrinsic_data_info
                .iter()
                .map(|xt| xt.blob_length)
                .sum::<u32>(),
            exports_count: item.export_segment_count,
        },
    })
}

fn work_package_authorizer(package: &WorkPackage) -> Result<AuthHash, PVMInvokeError> {
    Ok(hash::<Blake2b256>(
        &[
            package.auth_code_hash.as_slice(),
            package.config_blob.as_slice(),
        ]
        .concat(),
    )?)
}

fn build_segment_roots_lookup_table(
    package: &WorkPackage,
) -> Result<SegmentRootLookupTable, PVMInvokeError> {
    let lookup_entries_count = package.work_items.iter().fold(0, |acc, wi| {
        acc + wi
            .import_segment_ids
            .iter()
            .filter(|&import_info| {
                matches!(
                    import_info.work_package_id,
                    WorkPackageId::WorkPackageHash(_)
                )
            })
            .count()
    });
    if lookup_entries_count > MAX_REPORT_DEPENDENCIES {
        return Err(PVMInvokeError::SegmentLookupTableTooLarge);
    }
    unimplemented!("Recover work-packages being referenced and execute `compute_work_report` function to get erasure-roots corresponding to provided work-package hashes")
}

/// Computes a work-package into a corresponding work-report, invoking `refine` PVM entry-point (`Ψ_R`).
/// `erasure_shards` is the size of the assuring validator set, e.g. `|κ'|` of the most recent block.
///
/// Represents `Ξ` of the GP.
pub async fn compute_work_report(
    state_manager: Arc<StateManager>,
    package: WorkPackage,
    core_idx: CoreIndex,
    erasure_shards: u16,
) -> Result<WorkReport, PVMInvokeError> {
    let is_authorized_args = IsAuthorizedInvokeArgs {
        package: package.clone(),
        core_idx,
    };
    let IsAuthorizedResult {
        gas_used: auth_gas_used,
        work_execution_result,
    } = IsAuthorizedInvocation::is_authorized(state_manager.clone(), &is_authorized_args).await?;

    let auth_trace = match work_execution_result {
        WorkExecutionResult::Output(octets) => {
            if octets.len() > WORK_REPORT_OUTPUT_SIZE_LIMIT {
                return Err(PVMInvokeError::WorkReportBlobTooLarge);
            }
            octets
        }
        WorkExecutionResult::Error(e) => {
            return Err(PVMInvokeError::WorkPackageNotAuthorized(e));
        }
    };

    // Invoke Refine entry-point for each work-item
    let mut refined_items = RefinedWorkItemsState::new(auth_trace.len());
    for (item_idx, item) in package.work_items.iter().enumerate() {
        let args = RefineInvokeArgs {
            core_idx,
            item_idx,
            package: package.clone(),
            auth_trace: auth_trace.clone().into_vec(),
            import_segments: construct_import_segments(),
            export_segments_offset: refined_items.export_segments_offset,
            extrinsic_data_map: construct_extrinsic_data_info_map(),
        };
        let refine_result = RefineInvocation::refine(state_manager.clone(), &args).await?;
        refined_items.add_work_item(item, refine_result)?;
    }
    let RefinedWorkItemsState {
        digests,
        export_segments,
        ..
    } = refined_items;

    Ok(WorkReport {
        specs: build_avail_specs(
            &package,
            build_auditable_bundle(package.clone()),
            export_segments,
            erasure_shards,
        )?,
        refinement_context: package.context.clone(),
        core_index: core_idx,
        authorizer_hash: work_package_authorizer(&package)?,
        auth_gas_used,
        auth_trace,
        segment_roots_lookup: build_segment_roots_lookup_table(&package)?,
        digests,
    })
}

/// State of the refined work items of a package in `Ξ`, updated per work item in order.
struct RefinedWorkItemsState {
    /// `ℓ`: Sum of the export counts of the preceding work items, the export offset of the next work item
    export_segments_offset: usize,
    /// `z`: Size of the auth trace and the blob results of the preceding work items
    work_report_blob_size: usize,
    /// **`d`**: Work digests of the preceding work items
    digests: WorkDigests,
    /// **`ē`**: Export segments of the preceding work items, `m_e` segments per work item, concatenated
    export_segments: Vec<ExportDataSegment>,
}

impl RefinedWorkItemsState {
    fn new(auth_trace_size: usize) -> Self {
        Self {
            export_segments_offset: 0,
            work_report_blob_size: auth_trace_size,
            digests: WorkDigests::default(),
            export_segments: Vec::new(),
        }
    }

    /// Adds the digest and exports of the next work item `m` from its refine result.
    /// Only a blob result adds its size to `z`. Every work item adds `m_e` segments to the exports and `m_e` to `ℓ`.
    fn add_work_item(
        &mut self,
        item: &WorkItem,
        refine_result: RefineResult,
    ) -> Result<(), PVMInvokeError> {
        let RefineResult {
            gas_used,
            output,
            export_segments,
        } = refine_result;
        let export_segment_count = item.export_segment_count as usize;
        let (result, item_export_segments) = decide_work_item_result_and_exports(
            output,
            export_segments,
            export_segment_count,
            self.work_report_blob_size,
        );
        if let WorkExecutionResult::Output(octets) = &result {
            self.work_report_blob_size += octets.len();
        }
        self.export_segments_offset += export_segment_count;
        self.export_segments.extend(item_export_segments);
        self.digests
            .try_push(work_item_to_digest(item, result, gas_used)?)
            .map_err(|_| PVMInvokeError::WorkDigestsOverflow)
    }
}

/// Decides a work item's result and exports from its refine output `r` and exports `e`.
///
/// An output that takes the work report past its size limit gives oversize (`⊝`), and then an export count other than `export_segment_count` gives bad exports (`⊚`).
/// Otherwise an error `r` stays the result.
/// Every error result comes with `export_segment_count` zero segments in place of `e`.
/// `work_report_blob_size` is `z`, the size of the auth trace and the blob results of the preceding work items.
///
/// Represents `I` of the GP.
fn decide_work_item_result_and_exports(
    refine_output: WorkExecutionResult,
    export_segments: Vec<ExportDataSegment>,
    export_segment_count: usize,
    work_report_blob_size: usize,
) -> (WorkExecutionResult, Vec<ExportDataSegment>) {
    let zero_segments = || vec![ExportDataSegment::default(); export_segment_count];
    let output_size = match &refine_output {
        WorkExecutionResult::Output(octets) => octets.len(),
        WorkExecutionResult::Error(_) => 0,
    };
    if output_size + work_report_blob_size > WORK_REPORT_OUTPUT_SIZE_LIMIT {
        return (WorkExecutionResult::oversize(), zero_segments());
    }
    if export_segments.len() != export_segment_count {
        return (WorkExecutionResult::wrong_exports_count(), zero_segments());
    }
    if let WorkExecutionResult::Error(_) = refine_output {
        return (refine_output, zero_segments());
    }
    (refine_output, export_segments)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fr_common::SEGMENT_SIZE;
    use std::error::Error;

    /// Builds `count` export segments of nonzero octets, which tell refine exports apart from zero segments.
    fn nonzero_segments(count: usize) -> Result<Vec<ExportDataSegment>, Box<dyn Error>> {
        Ok(vec![
            ExportDataSegment::try_from(vec![1u8; SEGMENT_SIZE])?;
            count
        ])
    }

    fn zero_segments(count: usize) -> Vec<ExportDataSegment> {
        vec![ExportDataSegment::default(); count]
    }

    #[test]
    fn test_oversize_item_adds_zero_segments_but_no_blob_size() -> Result<(), Box<dyn Error>> {
        // A 10-octet auth trace. Item 1 (0-based) fills the size limit only if `z` leaves out the oversize output of item 0.
        let mut refined_items = RefinedWorkItemsState::new(10);
        let items = [2, 3].map(|export_segment_count| WorkItem {
            export_segment_count,
            ..Default::default()
        });
        let item_1_output = vec![0; WORK_REPORT_OUTPUT_SIZE_LIMIT - 10];
        refined_items.add_work_item(
            &items[0],
            RefineResult::ok(
                0,
                vec![0; WORK_REPORT_OUTPUT_SIZE_LIMIT],
                nonzero_segments(2)?,
            ),
        )?;
        refined_items.add_work_item(
            &items[1],
            RefineResult::ok(0, item_1_output.clone(), nonzero_segments(3)?),
        )?;

        let results: Vec<_> = refined_items
            .digests
            .iter()
            .map(|digest| digest.refine_result.clone())
            .collect();
        assert_eq!(
            results,
            vec![
                WorkExecutionResult::oversize(),
                WorkExecutionResult::ok(item_1_output)
            ]
        );
        // `Σ m_e` export segments, zero segments for item 0
        assert_eq!(
            refined_items.export_segments,
            [zero_segments(2), nonzero_segments(3)?].concat()
        );
        assert_eq!(refined_items.export_segments_offset, 5);
        Ok(())
    }

    #[test]
    fn test_oversize_ahead_of_bad_exports() -> Result<(), Box<dyn Error>> {
        // 1 octet past the size limit, with 1 export of the 2 declared
        let output = WorkExecutionResult::ok(vec![0; WORK_REPORT_OUTPUT_SIZE_LIMIT - 9]);
        let (result, exports) =
            decide_work_item_result_and_exports(output, nonzero_segments(1)?, 2, 10);
        assert_eq!(result, WorkExecutionResult::oversize());
        assert_eq!(exports, zero_segments(2));
        Ok(())
    }

    #[test]
    fn test_bad_exports_ahead_of_error_output() -> Result<(), Box<dyn Error>> {
        // A panicked item exports nothing, though it declares 2 exports
        let (result, exports) =
            decide_work_item_result_and_exports(WorkExecutionResult::panic(), vec![], 2, 0);
        assert_eq!(result, WorkExecutionResult::wrong_exports_count());
        assert_eq!(exports, zero_segments(2));
        Ok(())
    }

    #[test]
    fn test_bad_exports_with_zero_segments_of_export_count() -> Result<(), Box<dyn Error>> {
        // 3 exports of the 2 declared
        let output = WorkExecutionResult::ok(vec![1, 2, 3]);
        let (result, exports) =
            decide_work_item_result_and_exports(output, nonzero_segments(3)?, 2, 10);
        assert_eq!(result, WorkExecutionResult::wrong_exports_count());
        assert_eq!(exports, zero_segments(2));
        Ok(())
    }

    #[test]
    fn test_output_at_size_limit_with_its_exports() -> Result<(), Box<dyn Error>> {
        let output = WorkExecutionResult::ok(vec![0; WORK_REPORT_OUTPUT_SIZE_LIMIT - 10]);
        let (result, exports) =
            decide_work_item_result_and_exports(output.clone(), nonzero_segments(2)?, 2, 10);
        assert_eq!(result, output);
        assert_eq!(exports, nonzero_segments(2)?);
        Ok(())
    }
}

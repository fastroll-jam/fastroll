use crate::{utils::guarantor_rotation::GuarantorAssignment, validation::error::XtError};
use fr_block::{
    ancestors::AncestorEntry,
    header_db::BlockHeaderDB,
    types::extrinsics::guarantees::{GuaranteesCredential, GuaranteesXt, GuaranteesXtEntry},
};
use fr_codec::prelude::*;
use fr_common::{
    workloads::{
        common::RefinementContext,
        work_report::{RefineStats, ReportedWorkPackage, WorkReport},
    },
    CoreIndex, Hash32, TimeslotIndex, ACCUMULATION_GAS_PER_CORE, AUDIT_DA_IMPORT_FOOTPRINT,
    GUARANTOR_ROTATION_PERIOD, IS_AUTHORIZED_GAS_PER_WORK_PACKAGE, MAX_EXPORTS_PER_PACKAGE,
    MAX_EXTRINSICS_PER_PACKAGE, MAX_IMPORTS_PER_PACKAGE, MAX_LOOKUP_ANCHOR_AGE,
    MAX_PACKAGE_BUNDLE_SIZE, MAX_PACKAGE_INPUT_SIZE, MAX_REPORT_DEPENDENCIES,
    REFINE_GAS_PER_WORK_PACKAGE, WORK_REPORT_OUTPUT_SIZE_LIMIT, X_G,
};
use fr_crypto::{
    hash,
    signers::{ed25519::Ed25519Verifier, Verifier},
    types::{Ed25519PubKey, ValidatorKey},
    Blake2b256,
};
use fr_state::{
    manager::StateManager,
    types::{AccumulateHistory, AccumulateQueue, AuthPool, BlockHistory, PendingReports},
};
use std::{collections::HashSet, sync::Arc};

/// Validates contents of `GuaranteesXt` type.
///
/// # Validation Rules
///
/// ## Ordering
/// - Extrinsic entries must be ordered by the `work_report`'s `core_index` in ascending order.
///
/// ## Length Limit
/// - The length must not exceed `CORE_COUNT`.
///
/// ## Entry Validation
/// - `work_report`
///   - No duplicate `core_index` values are allowed within the extrinsic. Each core can only have
///     one work-report per extrinsic.
///   - The `core_index` must be below `|κ'|/3`, the number of active cores.
///   - The `erasure_shards` of the availability spec must equal `|κ'|`.
///   - The values a work-report gives must be within the work-package limits.
///     The sums of its digests' refine gas, imports, exports, extrinsic count and input size must not exceed `G_R`, `W_M`, `W_X`, `T` and `W_I`.
///     Its segment count must equal the total exports, its bundle length must not exceed `W_B` and its authorizer gas used must not exceed `G_I`.
///   - A new work-report must not be introduced for a core if a previous work-report is still
///     pending on that core, unless the pending report has timed out.
///   - A new work-report must have its `authorizer_hash` present in the current authorizer pool
///     of the core on which the work is reported.
///   - No duplicate work-package hashes are allowed across different work reports within the extrinsic.
///   - The anchor block of each work-report must be within the last `H = 8` blocks, and its details
///     (header hash, timeslot, state root, and Beefy root) must match those stored in the recent block history (`β_H†`).
///   - The lookup-anchor block for each work-report must be within the last `L = 14,400` timeslots.
///     Additionally, the lookup-anchor's timeslot and header hash must match an ancestor header,
///     and its posterior state root must match the prior state root of that ancestor's child header.
///   - The work-package hash of each work-report must not match any work-package hashes from reports
///     already made in the past and thus should not be present anywhere in `ρ`, `ω`, `ξ` or `β_H`.
///   - If the work-report depends on a prerequisite work-package, the prerequisite must either be
///     present in the current extrinsic or in the recent block history (`β_H`).
///   - All work digests within each work-report must predict the correct code hash for the
///     corresponding service at the time of report submission.
/// - `credentials`
///   - The length of the `credentials` array for each work-report must be either 2 or 3
///     (representing the number of guarantors for the core).
///   - Entries in `credentials` must be sorted by the validator index in ascending order.
///   - Each credential's signature must be a valid Ed25519 signature of a message that consists of
///     the hash of the work-report, signed by the public key corresponding to the validator index.
///   - The validator who signs the credential must be assigned to the core in question, either in
///     the current guarantor assignment rotation or in the previous rotation.
pub struct GuaranteesXtValidator {
    state_manager: Arc<StateManager>,
    header_db: Arc<BlockHeaderDB>,
    with_ancestors: bool, // FIXME: Remove in production or M1 fuzzing
}

impl GuaranteesXtValidator {
    pub fn new(
        state_manager: Arc<StateManager>,
        header_db: Arc<BlockHeaderDB>,
        with_ancestors: bool,
    ) -> Self {
        Self {
            state_manager,
            header_db,
            with_ancestors,
        }
    }

    /// Validates the entire `GuaranteesXt`.
    ///
    /// Returns `Ed25519PubKey`s of guarantors of all report entries.
    #[tracing::instrument(level = "debug", skip_all, name = "val_guarantees_xt")]
    pub async fn validate(
        &self,
        extrinsic: &GuaranteesXt,
        header_timeslot_index: TimeslotIndex,
    ) -> Result<HashSet<Ed25519PubKey>, XtError> {
        if extrinsic.is_empty() {
            return Ok(HashSet::new());
        }

        // Check if the entries are sorted
        if !extrinsic.as_ref().is_sorted() {
            return Err(XtError::GuaranteesNotSorted);
        }

        // Duplicate validation of core indices
        let mut work_report_cores = HashSet::new();
        let no_duplicate_cores = extrinsic
            .iter()
            .all(|entry| work_report_cores.insert(entry.work_report.core_index));
        if !no_duplicate_cores {
            return Err(XtError::DuplicateCoreIndex);
        }

        // Duplicate validation of work packages
        let mut work_package_hashes = HashSet::new();
        let no_duplicate_packages = extrinsic
            .iter()
            .all(|entry| work_package_hashes.insert(entry.work_report.work_package_hash()));
        if !no_duplicate_packages {
            return Err(XtError::DuplicateWorkPackageHash);
        }

        // Additionally, check the cardinality of work package hashes and the work reports
        if work_package_hashes.len() != extrinsic.len() {
            return Err(XtError::DuplicateWorkPackageHash);
        }

        // Extract exports manifests from the guarantee extrinsics
        let exports_manifests: Vec<ReportedWorkPackage> = extrinsic
            .iter()
            .map(|e| e.work_report.extract_exports_manifest())
            .collect();

        // Only the first `|κ'|/3` cores are active and take work reports
        let posterior_active_validator_count = self.state_manager.get_active_set().await?.len(); // |κ'|
        let active_core_count = posterior_active_validator_count / 3;
        if let Some(entry) = extrinsic
            .iter()
            .find(|entry| entry.work_report.core_index as usize >= active_core_count)
        {
            return Err(XtError::InactiveCoreIndex(entry.work_report.core_index));
        }

        // Each report is erasure-coded into one chunk per active validator
        if let Some(entry) = extrinsic.iter().find(|entry| {
            entry.work_report.specs.erasure_shards as usize != posterior_active_validator_count
        }) {
            return Err(XtError::InvalidErasureShards(
                entry.work_report.core_index,
                entry.work_report.specs.erasure_shards,
            ));
        }

        // Validate each entry
        let pending_reports = self.state_manager.get_pending_reports().await?; // ρ‡
        let pending_reports_clean = self.state_manager.get_pending_reports_clean().await?; // ρ
        let auth_pool = self.state_manager.get_auth_pool_clean().await?; // α
        let block_history = self.state_manager.get_block_history().await?; // β_H†
        let accumulate_queue = self.state_manager.get_accumulate_queue_clean().await?; // ω
        let accumulate_history = self.state_manager.get_accumulate_history_clean().await?; // ξ

        let mut all_guarantor_keys = HashSet::new(); // Remove duplicate guarantor keys
        for entry in extrinsic.iter() {
            let guarantor_keys = self
                .validate_entry(
                    entry,
                    &exports_manifests,
                    &pending_reports,
                    &pending_reports_clean,
                    &auth_pool,
                    &block_history,
                    &accumulate_queue,
                    &accumulate_history,
                    &work_package_hashes,
                    header_timeslot_index,
                )
                .await?;
            all_guarantor_keys.extend(guarantor_keys);
        }

        Ok(all_guarantor_keys)
    }

    /// Validates each `GuaranteesXtEntry`.
    ///
    /// Returns `Ed25519PubKey`s of guarantors of the report entry.
    #[allow(clippy::too_many_arguments)]
    #[tracing::instrument(level = "debug", skip_all)]
    async fn validate_entry(
        &self,
        entry: &GuaranteesXtEntry,
        exports_manifests: &[ReportedWorkPackage],
        pending_reports: &PendingReports,
        pending_reports_clean: &PendingReports,
        auth_pool: &AuthPool,
        block_history: &BlockHistory,
        accumulate_queue: &AccumulateQueue,
        accumulate_history: &AccumulateHistory,
        work_package_hashes: &HashSet<&Hash32>,
        header_timeslot_index: TimeslotIndex,
    ) -> Result<HashSet<Ed25519PubKey>, XtError> {
        self.validate_work_report(
            &entry.work_report,
            exports_manifests,
            pending_reports,
            pending_reports_clean,
            auth_pool,
            block_history,
            accumulate_queue,
            accumulate_history,
            work_package_hashes,
            header_timeslot_index,
        )
        .await?;

        self.validate_credentials(entry).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn validate_work_report(
        &self,
        work_report: &WorkReport,
        exports_manifests: &[ReportedWorkPackage],
        pending_reports: &PendingReports,
        pending_reports_clean: &PendingReports,
        auth_pool: &AuthPool,
        block_history: &BlockHistory,
        accumulate_queue: &AccumulateQueue,
        accumulate_history: &AccumulateHistory,
        work_package_hashes: &HashSet<&Hash32>,
        header_timeslot_index: TimeslotIndex,
    ) -> Result<(), XtError> {
        // Check that the work report has at least one work digest
        if work_report.digests.is_empty() {
            return Err(XtError::WorkReportWithoutDigests);
        }

        // Check work report output size limit
        if work_report.total_output_size() > WORK_REPORT_OUTPUT_SIZE_LIMIT {
            return Err(XtError::WorkReportOutputSizeLimitExceeded);
        }

        // Check gas limit of the work report
        if work_report.total_accumulation_gas_allotted() > ACCUMULATION_GAS_PER_CORE {
            return Err(XtError::WorkReportTotalGasTooHigh);
        }

        // Check the values of the work report against the work-package limits
        Self::validate_work_package_limits(work_report)?;

        // Check accumulate gas limit of each work digest
        for digest in &work_report.digests {
            let Some(target_service_account_metadata) = self
                .state_manager
                .get_account_metadata(digest.service_id)
                .await?
            else {
                // No service account is found from the global state with the service id specified in the work digest.
                // This implies incorrect work digest, since refine code must have been executed with the service code already.
                return Err(XtError::AccountOfWorkDigestNotFound(
                    work_report.core_index,
                    digest.service_id,
                ));
            };

            if digest.accumulate_gas_limit < target_service_account_metadata.gas_limit_accumulate {
                return Err(XtError::ServiceAccountGasLimitTooLow);
            }
        }

        // Check the core has no pending report
        let core_index = work_report.core_index;
        let core_pending_report = pending_reports
            .get_by_core_index(core_index)
            .map_err(|_| XtError::InvalidCoreIndex)?;
        if core_pending_report.is_some() {
            return Err(XtError::PendingReportExists(core_index));
        }

        // Check the authorizer hash
        if !auth_pool
            .get_by_core_index(core_index)
            .map_err(|_| XtError::InvalidCoreIndex)?
            .contains(&work_report.authorizer_hash)
        {
            return Err(XtError::InvalidAuthorizerHash(core_index));
        }

        // Validate anchor block
        self.validate_anchor_block(core_index, &work_report.refinement_context, block_history)?;

        // Validate lookup-anchor block
        self.validate_lookup_anchor_block(
            core_index,
            &work_report.refinement_context,
            header_timeslot_index,
            block_history,
        )
        .await?;

        // Check work package hash duplication in the whole work reports pipeline.
        Self::check_work_package_hash_duplication(
            core_index,
            work_report.work_package_hash(),
            block_history,
            accumulate_history,
            accumulate_queue,
            pending_reports_clean,
        )?;

        // Check the dependency items limit. Sum of the number of segment-root lookup dictionary items
        // and the number of prerequisites must not exceed `MAX_REPORT_DEPENDENCIES`
        let prerequisites_count = work_report
            .refinement_context
            .prerequisite_work_packages
            .len();
        let segment_root_lookup_entries_count = work_report.segment_roots_lookup.len();
        if prerequisites_count + segment_root_lookup_entries_count > MAX_REPORT_DEPENDENCIES {
            return Err(XtError::TooManyDependencies(core_index));
        }

        // Check the segment root lookup dictionary entries (WPH -> SR; exports manifest) can be found
        // either in the guarantees extrinsic in the same block or in the recent block history.
        let mut observable_exports_manifests = block_history.get_reported_packages_flattened();
        observable_exports_manifests.extend_from_slice(exports_manifests);

        for (wph, lookup_table_sr) in work_report.segment_roots_lookup.iter() {
            let observed_sr = observable_exports_manifests
                .iter()
                .find(|&r| &r.work_package_hash == wph)
                .map(|r| r.segment_root.clone())
                .ok_or(XtError::SegmentsRootLookupEntryNotFound)?;

            if &observed_sr != lookup_table_sr {
                return Err(XtError::SegmentsRoofLookupEntryInvalidValue);
            }
        }

        // Check prerequisite work-packages exist either in the guarantees extrinsic in the same block
        // or in the recent block history.
        for prerequisite_hash in work_report.prerequisites().iter() {
            if !work_package_hashes.contains(prerequisite_hash)
                && !block_history.check_work_package_hash_exists(prerequisite_hash)
            {
                return Err(XtError::PrerequisiteNotFound(
                    core_index,
                    prerequisite_hash.encode_hex(),
                ));
            }
        }

        // Validate work digests' code hashes
        self.validate_work_digests(work_report).await?;
        Ok(())
    }

    /// Checks that the values a work report gives are within the work-package limits.
    ///
    /// The work-package is not on-chain, so only the refine load of the digests, the bundle length and the authorizer gas used are bounded.
    /// The input size counts only the extrinsic sizes and imports, since the report gives no payload or authorizer data sizes.
    fn validate_work_package_limits(work_report: &WorkReport) -> Result<(), XtError> {
        let total = |refine_stats_value: fn(&RefineStats) -> usize| -> usize {
            work_report
                .digests
                .iter()
                .map(|digest| refine_stats_value(&digest.refine_stats))
                .sum()
        };

        if work_report.total_refine_gas_used() > REFINE_GAS_PER_WORK_PACKAGE {
            return Err(XtError::WorkReportRefineGasTooHigh);
        }

        if total(|stats| stats.imports_count as usize) > MAX_IMPORTS_PER_PACKAGE {
            return Err(XtError::WorkReportTooManyImports);
        }

        let exports_count = total(|stats| stats.exports_count as usize);
        if exports_count > MAX_EXPORTS_PER_PACKAGE {
            return Err(XtError::WorkReportTooManyExports);
        }
        if work_report.specs.segment_count as usize != exports_count {
            return Err(XtError::WorkReportSegmentCountMismatch);
        }

        if total(|stats| stats.extrinsics_count as usize) > MAX_EXTRINSICS_PER_PACKAGE {
            return Err(XtError::WorkReportTooManyExtrinsics);
        }

        let input_size = total(|stats| {
            stats.extrinsics_octets as usize
                + stats.imports_count as usize * AUDIT_DA_IMPORT_FOOTPRINT
        });
        if input_size > MAX_PACKAGE_INPUT_SIZE {
            return Err(XtError::WorkReportInputSizeTooLarge);
        }

        if work_report.specs.work_bundle_length as usize > MAX_PACKAGE_BUNDLE_SIZE {
            return Err(XtError::WorkReportBundleTooLarge);
        }

        if work_report.auth_gas_used > IS_AUTHORIZED_GAS_PER_WORK_PACKAGE {
            return Err(XtError::WorkReportAuthGasTooHigh);
        }
        Ok(())
    }

    /// Checks that the given work-package hash is not associated with any work reports
    /// made in the past by checking all work-package hashes that appear in the recent block histories,
    /// accumulate history, accumulate queue and pending reports state.
    fn check_work_package_hash_duplication(
        core_index: CoreIndex,
        work_package_hash: &Hash32,
        block_history: &BlockHistory,
        accumulate_history: &AccumulateHistory,
        accumulate_queue: &AccumulateQueue,
        pending_reports_clean: &PendingReports,
    ) -> Result<(), XtError> {
        // Check that the work-package hash is not in the block history
        if block_history.check_work_package_hash_exists(work_package_hash) {
            return Err(XtError::WorkPackageAlreadyInHistory(
                core_index,
                work_package_hash.encode_hex(),
            ));
        }

        // Check that the work-package hash is not found anywhere in accumulate history,
        // accumulate queue or pending reports.
        let mut package_hashes_from_already_available_set = HashSet::new();

        // Check from the accumulate history
        let mut package_hashes_from_acc_history = HashSet::new();
        for history_entry in accumulate_history.items.iter() {
            for wph in history_entry {
                package_hashes_from_acc_history.insert(wph.clone());
            }
        }

        // Check from the accumulate queue
        let mut package_hashes_from_acc_queue = HashSet::new();
        for wr_deps_maps in &accumulate_queue.items {
            for deps_map in wr_deps_maps {
                package_hashes_from_acc_queue.insert(deps_map.0.work_package_hash().clone());
            }
        }

        // Check from the pending reports
        let mut package_hashes_from_pending_reports = HashSet::new();
        for pending_report in pending_reports_clean.0.iter().filter_map(|x| x.as_ref()) {
            package_hashes_from_pending_reports
                .insert(pending_report.work_report().work_package_hash().clone());
        }

        package_hashes_from_already_available_set.extend(package_hashes_from_acc_history);
        package_hashes_from_already_available_set.extend(package_hashes_from_acc_queue);
        package_hashes_from_already_available_set.extend(package_hashes_from_pending_reports);

        if package_hashes_from_already_available_set.contains(work_package_hash) {
            return Err(XtError::WorkPackageAlreadyInPipeline(
                core_index,
                work_package_hash.encode_hex(),
            ));
        }
        Ok(())
    }

    fn validate_anchor_block(
        &self,
        core_index: CoreIndex,
        work_report_context: &RefinementContext,
        block_history: &BlockHistory,
    ) -> Result<(), XtError> {
        let anchor_hash = &work_report_context.anchor_header_hash;
        let anchor_state_root = &work_report_context.anchor_state_root;
        let anchor_beefy_root = &work_report_context.anchor_beefy_root;

        // Check that the anchor block is within the last H blocks
        let anchor_in_block_history =
            block_history
                .get_by_header_hash(anchor_hash)
                .ok_or(XtError::AnchorBlockNotFound(
                    core_index,
                    anchor_hash.encode_hex(),
                ))?;

        // Validate contents of the anchor block if it exists in the recent block history
        if &anchor_in_block_history.header_hash != anchor_hash {
            return Err(XtError::InvalidAnchorHeaderHash(
                core_index,
                anchor_hash.encode_hex(),
            ));
        }
        if &anchor_in_block_history.state_root != anchor_state_root {
            return Err(XtError::InvalidAnchorStateRoot(
                core_index,
                anchor_hash.encode_hex(),
            ));
        }
        if &anchor_in_block_history.accumulation_result_mmr_root != anchor_beefy_root {
            return Err(XtError::InvalidAnchorBeefyRoot(
                core_index,
                anchor_hash.encode_hex(),
            ));
        }
        if anchor_in_block_history.timeslot != work_report_context.anchor_timeslot {
            return Err(XtError::InvalidAnchorTimeslot(
                core_index,
                anchor_hash.encode_hex(),
            ));
        }
        Ok(())
    }

    async fn validate_lookup_anchor_block(
        &self,
        core_index: CoreIndex,
        work_report_context: &RefinementContext,
        header_timeslot_index: TimeslotIndex,
        block_history: &BlockHistory,
    ) -> Result<(), XtError> {
        let lookup_anchor_hash = &work_report_context.lookup_anchor_header_hash;
        let lookup_anchor_timeslot = work_report_context.lookup_anchor_timeslot;

        // Check that lookup-anchor block is within the last L timeslots
        if lookup_anchor_timeslot
            < header_timeslot_index.saturating_sub(MAX_LOOKUP_ANCHOR_AGE as u32)
        {
            return Err(XtError::LookupAnchorBlockTimeout(
                core_index,
                lookup_anchor_hash.encode_hex(),
            ));
        }

        // Check the lookup-anchor block is found from the BlockHeaderDB ancestor set.
        if self.with_ancestors {
            self.validate_lookup_anchor_block_against_ancestor_set(
                core_index,
                work_report_context,
                block_history,
            )
            .await?;
        }
        Ok(())
    }

    /// Checks the lookup-anchor block `h` and its child `h'` against the ancestor set `A` (from BlockHeaderDB).
    /// `h` must match the lookup-anchor timeslot and header hash, and `h'_r` must equal the lookup-anchor state root.
    ///
    /// The posterior state root of `h` comes from `β_H†` for the recent blocks, whose last entry holds `H_r` of the
    /// current header, and otherwise from the child header recorded in the ancestor set.
    /// An ancestor known only by its timeslot and header hash, e.g. from the fuzzer ancestry, has no child header,
    /// so its state root is not checked.
    async fn validate_lookup_anchor_block_against_ancestor_set(
        &self,
        core_index: CoreIndex,
        work_report_context: &RefinementContext,
        block_history: &BlockHistory,
    ) -> Result<(), XtError> {
        let lookup_anchor_hash = &work_report_context.lookup_anchor_header_hash;
        let lookup_anchor_ancestor_entry: AncestorEntry = (
            work_report_context.lookup_anchor_timeslot,
            lookup_anchor_hash.clone(),
        );
        if !self
            .header_db
            .header_exists_in_ancestor_set(&lookup_anchor_ancestor_entry)
        {
            return Err(XtError::LookupAnchorBlockNotFoundFromAncestorSet(
                core_index,
                lookup_anchor_hash.encode_hex(),
            ));
        }

        let lookup_anchor_posterior_state_root = block_history
            .get_by_header_hash(lookup_anchor_hash)
            .map(|entry| entry.state_root.clone())
            .or_else(|| {
                self.header_db
                    .ancestor_posterior_state_root(lookup_anchor_hash)
            });
        if let Some(posterior_state_root) = lookup_anchor_posterior_state_root {
            if posterior_state_root != work_report_context.lookup_anchor_state_root {
                return Err(XtError::InvalidLookupAnchorStateRoot(
                    core_index,
                    lookup_anchor_hash.encode_hex(),
                ));
            }
        }
        Ok(())
    }

    async fn validate_work_digests(&self, work_report: &WorkReport) -> Result<(), XtError> {
        for digest in &work_report.digests {
            let service_code_hash = self
                .state_manager
                .get_account_code_hash(digest.service_id)
                .await?
                .ok_or(XtError::AccountOfWorkDigestNotFound(
                    work_report.core_index,
                    digest.service_id,
                ))?;

            // code hash doesn't match
            if service_code_hash != digest.service_code_hash {
                return Err(XtError::InvalidCodeHash(
                    work_report.core_index,
                    digest.service_id,
                    digest.service_code_hash.encode_hex(),
                ));
            }
        }
        Ok(())
    }

    async fn validate_credentials(
        &self,
        entry: &GuaranteesXtEntry,
    ) -> Result<HashSet<Ed25519PubKey>, XtError> {
        let credentials = entry.credentials();
        // Check the length limit
        if !(credentials.len() == 2 || credentials.len() == 3) {
            return Err(XtError::InvalidGuarantorCount(
                credentials.len(),
                entry.work_report.core_index,
            ));
        }

        // Check if the entries are sorted
        if !credentials.is_sorted() {
            return Err(XtError::CredentialsNotSorted(entry.work_report.core_index));
        }

        // Duplicate validation of validator indices
        let mut validator_indices = HashSet::new();
        let no_duplicate_indices = credentials
            .iter()
            .all(|c| validator_indices.insert(c.validator_index));
        if !no_duplicate_indices {
            return Err(XtError::DuplicateGuarantor);
        }

        // Validate each credential
        let mut guarantor_keys = HashSet::new();
        for credential in credentials {
            let guarantor = self
                .validate_credential(&entry.work_report, entry.timeslot_index, credential)
                .await?;
            guarantor_keys.insert(guarantor);
        }

        Ok(guarantor_keys)
    }

    async fn validate_credential(
        &self,
        work_report: &WorkReport,
        entry_timeslot_index: TimeslotIndex,
        credential: &GuaranteesCredential,
    ) -> Result<Ed25519PubKey, XtError> {
        // Verify the signature
        let hash = hash::<Blake2b256>(&work_report.encode()?)?;
        let message = [X_G, hash.as_slice()].concat();

        // Get core indices and validator keys
        let current_timeslot_index = self.state_manager.get_timeslot().await?.slot();
        let guarantor_assignment = self
            .get_guarantor_assignment(entry_timeslot_index, current_timeslot_index)
            .await?;

        let guarantor_public_key = guarantor_assignment
            .validator_keys
            .get_validator_ed25519_key(credential.validator_index)
            .ok_or(XtError::InvalidValidatorIndex)?;

        // A key equal to the null key `K_0` in `M` or `M*` belongs to an offender replaced by `Φ`
        if guarantor_public_key == &ValidatorKey::NULL.ed25519 {
            return Err(XtError::BannedValidator(credential.validator_index));
        }

        let ed25519_verifier = Ed25519Verifier::new(guarantor_public_key.clone());
        ed25519_verifier
            .verify_message(&message, &credential.signature)
            .map_err(|_| XtError::InvalidGuaranteesSignature(credential.validator_index))?;

        // Verify the timeslot of the work report is within a valid range (not in the future)
        if entry_timeslot_index > current_timeslot_index {
            return Err(XtError::WorkReportTimeslotInFuture);
        }

        // Verify the timeslot of the work report is within a valid range (not older than the previous guarantor rotation)
        if entry_timeslot_index
            < GUARANTOR_ROTATION_PERIOD as u32
                * ((current_timeslot_index / GUARANTOR_ROTATION_PERIOD as u32).saturating_sub(1))
        {
            return Err(XtError::WorkReportTimeslotTooOld);
        }

        // Verify if the guarantor is assigned to the core index specified in the work report
        let assigned_core = guarantor_assignment.core_indices[credential.validator_index as usize];
        if assigned_core != work_report.core_index {
            return Err(XtError::GuarantorNotAssignedForCore(
                credential.validator_index,
                assigned_core,
                work_report.core_index,
            ));
        }

        Ok(guarantor_public_key.clone())
    }

    pub async fn get_guarantor_assignment(
        &self,
        entry_timeslot_index: TimeslotIndex,
        current_timeslot_index: TimeslotIndex,
    ) -> Result<GuarantorAssignment, XtError> {
        let within_same_rotation_period = current_timeslot_index / GUARANTOR_ROTATION_PERIOD as u32
            == entry_timeslot_index / GUARANTOR_ROTATION_PERIOD as u32;
        Ok(if within_same_rotation_period {
            GuarantorAssignment::current_guarantor_assignments(self.state_manager.as_ref()).await?
        } else {
            GuarantorAssignment::previous_guarantor_assignments(self.state_manager.as_ref()).await?
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fr_common::workloads::work_report::{WorkDigest, WorkDigests, WorkExecutionResult};
    use std::error::Error;

    /// Builds a work report whose values are all at the work-package limits.
    ///
    /// Each refine load is split across two digests, so the checks must sum them.
    /// The imports take `W_M * W_F` of the input size and the extrinsic size takes the rest of `W_I`.
    fn work_report_at_limits() -> Result<WorkReport, Box<dyn Error>> {
        let first_refine_stats = RefineStats {
            refine_gas_used: REFINE_GAS_PER_WORK_PACKAGE / 2,
            imports_count: MAX_IMPORTS_PER_PACKAGE as u16,
            extrinsics_count: (MAX_EXTRINSICS_PER_PACKAGE / 2) as u16,
            extrinsics_octets: 0,
            exports_count: (MAX_EXPORTS_PER_PACKAGE / 2) as u16,
        };
        let second_refine_stats = RefineStats {
            refine_gas_used: REFINE_GAS_PER_WORK_PACKAGE - REFINE_GAS_PER_WORK_PACKAGE / 2,
            imports_count: 0,
            extrinsics_count: (MAX_EXTRINSICS_PER_PACKAGE - MAX_EXTRINSICS_PER_PACKAGE / 2) as u16,
            extrinsics_octets: (MAX_PACKAGE_INPUT_SIZE
                - MAX_IMPORTS_PER_PACKAGE * AUDIT_DA_IMPORT_FOOTPRINT)
                as u32,
            exports_count: (MAX_EXPORTS_PER_PACKAGE - MAX_EXPORTS_PER_PACKAGE / 2) as u16,
        };
        let digests = [first_refine_stats, second_refine_stats]
            .into_iter()
            .map(|refine_stats| WorkDigest {
                service_id: 0,
                service_code_hash: Default::default(),
                payload_hash: Default::default(),
                accumulate_gas_limit: 0,
                refine_result: WorkExecutionResult::ok_empty(),
                refine_stats,
            })
            .collect::<Vec<_>>();

        let mut work_report = WorkReport {
            auth_gas_used: IS_AUTHORIZED_GAS_PER_WORK_PACKAGE,
            digests: WorkDigests::try_from(digests)?,
            ..Default::default()
        };
        work_report.specs.segment_count = MAX_EXPORTS_PER_PACKAGE as u16;
        work_report.specs.work_bundle_length = MAX_PACKAGE_BUNDLE_SIZE as u32;
        Ok(work_report)
    }

    mod validate_tests {
        use super::*;
        use fr_block::types::extrinsics::guarantees::GuaranteesXtEntries;
        use fr_common::{is_validator_set_size, MAX_VALIDATOR_COUNT};
        use fr_crypto::types::{ValidatorKey, ValidatorKeySet, ValidatorKeys};
        use fr_state::{test_utils::init_db_and_manager, types::ActiveSet};
        use tempfile::tempdir;

        /// `|κ'|`, a set smaller than `MAX_VALIDATOR_COUNT` that makes only cores 0 to 2 active.
        /// `tiny` has no set of this size, so the tests return early there.
        const ACTIVE_VALIDATOR_COUNT: usize = 9;

        /// Validates a guarantees extrinsic of one report on `core_index` with `erasure_shards`, under a `κ'` of `ACTIVE_VALIDATOR_COUNT` validators.
        async fn validate_one_report(
            core_index: CoreIndex,
            erasure_shards: u16,
        ) -> Result<Result<HashSet<Ed25519PubKey>, XtError>, Box<dyn Error>> {
            let temp_dir = tempdir()?;
            let (header_db, state_manager) = init_db_and_manager(temp_dir.path().join("db"));
            let active_set =
                ValidatorKeys::try_from(vec![ValidatorKey::default(); ACTIVE_VALIDATOR_COUNT])?;
            state_manager
                .add_active_set(ActiveSet(ValidatorKeySet(active_set)))
                .await?;
            let validator =
                GuaranteesXtValidator::new(Arc::new(state_manager), Arc::new(header_db), false);

            let mut work_report = WorkReport {
                core_index,
                ..Default::default()
            };
            work_report.specs.erasure_shards = erasure_shards;
            let extrinsic = GuaranteesXt {
                items: GuaranteesXtEntries::try_from(vec![GuaranteesXtEntry {
                    work_report,
                    timeslot_index: 0,
                    credentials: Vec::new(),
                }])?,
            };
            Ok(validator.validate(&extrinsic, 0).await)
        }

        #[tokio::test]
        async fn test_core_at_active_core_count_is_rejected() -> Result<(), Box<dyn Error>> {
            if !is_validator_set_size(ACTIVE_VALIDATOR_COUNT) {
                return Ok(());
            }
            let first_inactive_core_index = (ACTIVE_VALIDATOR_COUNT / 3) as CoreIndex; // |κ'|/3
            let result =
                validate_one_report(first_inactive_core_index, ACTIVE_VALIDATOR_COUNT as u16)
                    .await?;
            assert!(
                matches!(result, Err(XtError::InactiveCoreIndex(core_index)) if core_index == first_inactive_core_index),
                "{result:?}"
            );
            Ok(())
        }

        #[tokio::test]
        async fn test_erasure_shards_other_than_active_validator_count_are_rejected(
        ) -> Result<(), Box<dyn Error>> {
            if !is_validator_set_size(ACTIVE_VALIDATOR_COUNT) {
                return Ok(());
            }
            // One shard per validator of the largest set instead of `κ'`.
            let erasure_shards = MAX_VALIDATOR_COUNT as u16;
            let result = validate_one_report(0, erasure_shards).await?;
            assert!(
                matches!(result, Err(XtError::InvalidErasureShards(0, shards)) if shards == erasure_shards),
                "{result:?}"
            );
            Ok(())
        }
    }

    mod validate_work_package_limits_tests {
        use super::*;
        use fr_common::UnsignedGas;
        use std::mem::discriminant;

        /// A case of `test_work_report_beyond_a_limit_is_rejected`, given as a description, the change that takes the work report beyond one limit and the expected error.
        type BeyondLimitCase = (&'static str, fn(&mut WorkReport), XtError);

        #[test]
        fn test_work_report_at_limits_is_valid() -> Result<(), Box<dyn Error>> {
            GuaranteesXtValidator::validate_work_package_limits(&work_report_at_limits()?)?;
            Ok(())
        }

        #[test]
        fn test_work_report_beyond_a_limit_is_rejected() -> Result<(), Box<dyn Error>> {
            let cases: [BeyondLimitCase; 10] = [
                (
                    "refine gas one above G_R",
                    |report| report.digests[1].refine_stats.refine_gas_used += 1,
                    XtError::WorkReportRefineGasTooHigh,
                ),
                (
                    "refine gas past the 64-bit maximum",
                    |report| report.digests[0].refine_stats.refine_gas_used = UnsignedGas::MAX,
                    XtError::WorkReportRefineGasTooHigh,
                ),
                (
                    "imports one above W_M",
                    |report| report.digests[1].refine_stats.imports_count += 1,
                    XtError::WorkReportTooManyImports,
                ),
                (
                    "exports one above W_X",
                    |report| {
                        report.digests[1].refine_stats.exports_count += 1;
                        report.specs.segment_count += 1;
                    },
                    XtError::WorkReportTooManyExports,
                ),
                (
                    "segment count one below the total exports",
                    |report| report.specs.segment_count -= 1,
                    XtError::WorkReportSegmentCountMismatch,
                ),
                (
                    "segment count one above the total exports",
                    |report| report.specs.segment_count += 1,
                    XtError::WorkReportSegmentCountMismatch,
                ),
                (
                    "extrinsics one above T",
                    |report| report.digests[1].refine_stats.extrinsics_count += 1,
                    XtError::WorkReportTooManyExtrinsics,
                ),
                (
                    "input size one above W_I",
                    |report| report.digests[1].refine_stats.extrinsics_octets += 1,
                    XtError::WorkReportInputSizeTooLarge,
                ),
                (
                    "bundle length one above W_B",
                    |report| report.specs.work_bundle_length += 1,
                    XtError::WorkReportBundleTooLarge,
                ),
                (
                    "authorizer gas one above G_I",
                    |report| report.auth_gas_used += 1,
                    XtError::WorkReportAuthGasTooHigh,
                ),
            ];

            for (case, exceed_limit, expected_error) in cases {
                let mut work_report = work_report_at_limits()?;
                exceed_limit(&mut work_report);
                let result = GuaranteesXtValidator::validate_work_package_limits(&work_report);
                assert!(
                    matches!(&result, Err(error) if discriminant(error) == discriminant(&expected_error)),
                    "{case}: expected {expected_error:?}, got {result:?}"
                );
            }
            Ok(())
        }
    }

    mod validate_work_report_tests {
        use super::*;
        use fr_state::test_utils::init_db_and_manager;
        use tempfile::tempdir;

        #[tokio::test]
        async fn test_work_report_beyond_a_limit_is_rejected() -> Result<(), Box<dyn Error>> {
            // The work-package limits are checked before any state is read, so an empty state suffices.
            let temp_dir = tempdir()?;
            let (header_db, state_manager) = init_db_and_manager(temp_dir.path().join("db"));
            let validator =
                GuaranteesXtValidator::new(Arc::new(state_manager), Arc::new(header_db), false);
            let mut work_report = work_report_at_limits()?;
            work_report.specs.work_bundle_length += 1;

            let result = validator
                .validate_work_report(
                    &work_report,
                    &[],
                    &PendingReports::default(),
                    &PendingReports::default(),
                    &AuthPool::default(),
                    &BlockHistory::default(),
                    &AccumulateQueue::default(),
                    &AccumulateHistory::default(),
                    &HashSet::new(),
                    0,
                )
                .await;
            assert!(
                matches!(result, Err(XtError::WorkReportBundleTooLarge)),
                "{result:?}"
            );
            Ok(())
        }
    }
}

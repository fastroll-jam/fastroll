use crate::error::TransitionError;
use fr_block::types::extrinsics::{
    assurances::AssurancesXt, guarantees::GuaranteesXt, preimages::PreimagesXt, Extrinsics,
};
use fr_common::{workloads::WorkReport, CoreIndex, ValidatorIndex};
use fr_crypto::types::Ed25519PubKey;
use fr_pvm_types::stats::AccumulateStats;
use fr_state::{
    cache::StateMut,
    error::StateManagerError,
    manager::StateManager,
    types::{CoreStats, ServiceStats},
};
use std::{collections::HashSet, sync::Arc};

/// State transition function of `OnChainStatistics`
pub async fn transition_onchain_statistics(
    state_manager: Arc<StateManager>,
    epoch_progressed: bool,
    header_block_author_index: ValidatorIndex,
    xts: &Extrinsics,
    available_reports: &[WorkReport],
    reporter_keys: &HashSet<Ed25519PubKey>,
    accumulate_stats: AccumulateStats,
) -> Result<(), TransitionError> {
    // Assurances count toward the epoch they were made in, before its rotation (`π_V†`)
    handle_validator_assurances_accumulation(state_manager.clone(), &xts.assurances).await?;

    if epoch_progressed {
        handle_new_epoch_transition(state_manager.clone()).await?;
    }

    // Validator stats accumulator transition (the first entry of the `ValidatorStats`)
    handle_validator_stats_accumulation(
        state_manager.clone(),
        header_block_author_index,
        xts,
        reporter_keys,
    )
    .await?;
    handle_per_block_transition(
        state_manager,
        &xts.assurances,
        &xts.guarantees,
        &xts.preimages,
        available_reports,
        &accumulate_stats,
    )
    .await?;

    Ok(())
}

async fn handle_new_epoch_transition(
    state_manager: Arc<StateManager>,
) -> Result<(), TransitionError> {
    let stats = state_manager.get_onchain_statistics().await?;
    let prior_current_epoch_stats = stats.validator_stats.current_epoch_stats();
    let posterior_active_validator_count = state_manager.get_active_set().await?.len(); // |κ'|

    state_manager
        .with_mut_onchain_statistics(StateMut::Update, |stats| -> Result<(), StateManagerError> {
            stats
                .validator_stats
                .replace_previous_epoch_stats(prior_current_epoch_stats.clone());
            stats
                .validator_stats
                .clear_current_epoch_stats(posterior_active_validator_count)?;
            Ok(())
        })
        .await?;

    Ok(())
}

/// Credits each assurer in `π_V`, whose entries follow `κ` before an epoch rotation.
async fn handle_validator_assurances_accumulation(
    state_manager: Arc<StateManager>,
    assurances: &AssurancesXt,
) -> Result<(), TransitionError> {
    // Assurer indices must be below `|π_V|`, which equals `|κ|`.
    let current_epoch_stats_count = state_manager
        .get_onchain_statistics()
        .await?
        .validator_stats
        .current_epoch_stats()
        .len();
    if let Some(assurance) = assurances
        .iter()
        .find(|assurance| assurance.validator_index as usize >= current_epoch_stats_count)
    {
        return Err(TransitionError::ValidatorIndexOutOfBounds(
            assurance.validator_index,
        ));
    }

    state_manager
        .with_mut_onchain_statistics(StateMut::Update, |stats| -> Result<(), StateManagerError> {
            for assurance in assurances.iter() {
                stats
                    .validator_stats
                    .current_epoch_validator_stats_mut(assurance.validator_index)
                    .assurances_count += 1;
            }
            Ok(())
        })
        .await?;
    Ok(())
}

async fn handle_validator_stats_accumulation(
    state_manager: Arc<StateManager>,
    header_block_author_index: ValidatorIndex,
    xts: &Extrinsics,
    reporter_keys: &HashSet<Ed25519PubKey>,
) -> Result<(), TransitionError> {
    let current_active_set = state_manager.get_active_set().await?;
    // `H_v`: The block author index must be below `|κ'|`, the size of `π_V`.
    if header_block_author_index as usize >= current_active_set.len() {
        return Err(TransitionError::ValidatorIndexOutOfBounds(
            header_block_author_index,
        ));
    }
    let validator_keys = (0..current_active_set.len() as ValidatorIndex)
        .map(|validator_index| {
            current_active_set
                .get_validator_ed25519_key(validator_index)
                .ok_or(TransitionError::ValidatorIndexOutOfBounds(validator_index))
        })
        .collect::<Result<Vec<_>, _>>()?;

    state_manager
        .with_mut_onchain_statistics(StateMut::Update, |stats| -> Result<(), StateManagerError> {
            let current_epoch_author_stats = stats
                .validator_stats
                .current_epoch_validator_stats_mut(header_block_author_index);

            current_epoch_author_stats.blocks_produced_count += 1;
            current_epoch_author_stats.tickets_count += xts.tickets.len() as u32;
            current_epoch_author_stats.preimages_count += xts.preimages.len() as u32;
            current_epoch_author_stats.preimage_data_octets_count +=
                xts.preimages.total_preimage_data_len() as u32;

            for (validator_stats, validator_ed25519_key) in stats
                .validator_stats
                .current_epoch_stats_mut()
                .iter_mut()
                .zip(&validator_keys)
            {
                // Update `guarantees_count` if the current validator's Ed25519 public key is in reporters set.
                if reporter_keys.contains(validator_ed25519_key) {
                    validator_stats.guarantees_count += 1;
                }
            }
            Ok(())
        })
        .await?;

    Ok(())
}

async fn handle_per_block_transition(
    state_manager: Arc<StateManager>,
    assurances: &AssurancesXt,
    guarantees: &GuaranteesXt,
    preimages: &PreimagesXt,
    available_reports: &[WorkReport],
    accumulate_stats: &AccumulateStats,
) -> Result<(), TransitionError> {
    // Update core stats
    let mut core_stats = CoreStats::default();
    for report in guarantees.extract_work_reports() {
        let entry = core_stats.core_stats_entry_mut(report.core_index);
        entry.work_bundle_length += report.specs.work_bundle_length;
        for digest in report.digests {
            entry.accumulate_refine_stats(&digest.refine_stats);
        }
    }
    for report in available_reports {
        let entry = core_stats.core_stats_entry_mut(report.core_index);
        entry.da_items_size += report.specs.da_load();
    }
    for (i, count) in assurances.cores_assurances_counts().iter().enumerate() {
        let entry = core_stats.core_stats_entry_mut(i as CoreIndex);
        entry.assurers_count = *count as u16;
    }

    // Update service stats, starting from the accumulation statistics `I`
    let mut service_stats = ServiceStats::from(accumulate_stats);
    for digest in guarantees
        .extract_work_reports()
        .into_iter()
        .flat_map(|wr| wr.digests)
    {
        let entry = service_stats.service_stats_entry_mut(digest.service_id);
        entry.accumulate_refine_stats(&digest.refine_stats);
    }
    for preimage in &preimages.items {
        let entry = service_stats.service_stats_entry_mut(preimage.service_id);
        entry.add_preimage_load(preimage)
    }

    state_manager
        .with_mut_onchain_statistics(StateMut::Update, |stats| -> Result<(), StateManagerError> {
            stats.core_stats = core_stats;
            stats.service_stats = service_stats;
            Ok(())
        })
        .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fr_common::MAX_VALIDATOR_COUNT;
    use fr_crypto::types::{ValidatorKey, ValidatorKeySet, ValidatorKeys};
    use fr_state::{
        test_utils::init_db_and_manager,
        types::{ActiveSet, EpochValidatorStats, OnChainStatistics, ValidatorStats},
    };
    use std::error::Error;
    use tempfile::tempdir;

    #[tokio::test]
    async fn test_new_epoch_resizes_current_stats_to_posterior_active_set(
    ) -> Result<(), Box<dyn Error>> {
        // `κ'` of 6 validators follows an epoch of `MAX_VALIDATOR_COUNT` validators.
        const POSTERIOR_ACTIVE_VALIDATOR_COUNT: usize = 6;
        let temp_dir = tempdir()?;
        let (_header_db, state_manager) = init_db_and_manager(temp_dir.path().join("db"));
        let state_manager = Arc::new(state_manager);

        let mut prior_current_epoch_stats = EpochValidatorStats::zeroed(MAX_VALIDATOR_COUNT)?;
        prior_current_epoch_stats
            .validator_stats_mut((MAX_VALIDATOR_COUNT - 1) as ValidatorIndex)
            .blocks_produced_count = 1;
        state_manager
            .add_onchain_statistics(OnChainStatistics {
                validator_stats: ValidatorStats {
                    curr: prior_current_epoch_stats.clone(),
                    prev: EpochValidatorStats::default(),
                },
                ..Default::default()
            })
            .await?;
        let posterior_active_set = ValidatorKeys::try_from(vec![
            ValidatorKey::default();
            POSTERIOR_ACTIVE_VALIDATOR_COUNT
        ])?;
        state_manager
            .add_active_set(ActiveSet(ValidatorKeySet(posterior_active_set)))
            .await?;

        handle_new_epoch_transition(state_manager.clone()).await?;

        let validator_stats = state_manager
            .get_onchain_statistics()
            .await?
            .validator_stats;
        assert_eq!(
            validator_stats.current_epoch_stats(),
            &EpochValidatorStats::zeroed(POSTERIOR_ACTIVE_VALIDATOR_COUNT)?
        );
        assert_eq!(
            validator_stats.previous_epoch_stats(),
            &prior_current_epoch_stats
        );
        Ok(())
    }
}

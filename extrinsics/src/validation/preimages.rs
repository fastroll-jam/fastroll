use crate::validation::error::XtError;
use fr_block::types::extrinsics::preimages::{PreimagesXt, PreimagesXtEntry};
use fr_common::{MAX_PREIMAGES_PER_EXTRINSIC, MAX_PREIMAGE_DATA_SIZE_PER_EXTRINSIC};
use fr_crypto::{hash, Blake2b256};
use fr_state::manager::StateManager;
use std::{collections::HashSet, sync::Arc};

/// Validate contents of `PreimagesXt` type.
///
/// # Validation Rules
///
/// ## Ordering
/// - Extrinsic entries must be ordered by their `(service_id, preimage_data)` pairs.
///
/// ## Length Limit
/// - The extrinsic may have at most `MAX_PREIMAGES_PER_EXTRINSIC` (`N_P`) entries.
/// - The total size of preimage data in the extrinsic may be at most `MAX_PREIMAGE_DATA_SIZE_PER_EXTRINSIC` (`N_D`) octets.
///
/// ## Entry Validation
/// - No duplicate entries are allowed within the extrinsic.
/// - Each preimage must be requested by its service and not yet provided, both in the prior `δ`.
///   So its lookups entry is empty and its preimage is absent, even if the block has changed them by accumulation.
pub struct PreimagesXtValidator {
    state_manager: Arc<StateManager>,
}

impl PreimagesXtValidator {
    pub fn new(state_manager: Arc<StateManager>) -> Self {
        Self { state_manager }
    }

    /// Validates the entire `PreimagesXt`.
    #[tracing::instrument(level = "debug", skip_all, name = "val_preimages_xt")]
    pub async fn validate(&self, extrinsic: &PreimagesXt) -> Result<(), XtError> {
        if extrinsic.is_empty() {
            return Ok(());
        }

        Self::validate_limits(extrinsic)?;

        // Check if the entries are sorted
        if !extrinsic.is_sorted() {
            return Err(XtError::PreimageLookupsNotSorted);
        }

        // Duplicate validation of the preimage entries
        let mut entries = HashSet::new();
        let no_duplicate = extrinsic.iter().all(|entry| entries.insert(entry));
        if !no_duplicate {
            return Err(XtError::DuplicatePreimageLookup);
        }

        for entry in extrinsic.iter() {
            self.validate_entry(entry).await?;
        }

        Ok(())
    }

    /// Checks the entry count against `N_P` and the total size of preimage data against `N_D`.
    fn validate_limits(extrinsic: &PreimagesXt) -> Result<(), XtError> {
        if extrinsic.len() > MAX_PREIMAGES_PER_EXTRINSIC {
            return Err(XtError::PreimagesEntryLimitExceeded(
                extrinsic.len(),
                MAX_PREIMAGES_PER_EXTRINSIC,
            ));
        }

        let preimage_data_size = extrinsic.total_preimage_data_len();
        if preimage_data_size > MAX_PREIMAGE_DATA_SIZE_PER_EXTRINSIC {
            return Err(XtError::PreimageDataSizeLimitExceeded(
                preimage_data_size,
                MAX_PREIMAGE_DATA_SIZE_PER_EXTRINSIC,
            ));
        }

        Ok(())
    }

    /// Validates each `PreimagesXtEntry`.
    #[tracing::instrument(level = "debug", skip_all)]
    async fn validate_entry(&self, entry: &PreimagesXtEntry) -> Result<(), XtError> {
        let service_id = entry.service_id;
        let preimage_data_len = entry.preimage_data_len();
        let preimage_data_hash = hash::<Blake2b256>(&entry.preimage_data)?;
        let lookups_key = &(preimage_data_hash.clone(), preimage_data_len as u32);

        // Preimage must not be already integrated (Check against `δ`)
        if self
            .state_manager
            .get_account_preimages_entry_clean(service_id, &preimage_data_hash)
            .await?
            .is_some()
        {
            return Err(XtError::PreimageAlreadyIntegrated(service_id));
        }

        // Preimage must be solicited (Check against `δ`)
        match self
            .state_manager
            .get_account_lookups_entry_clean(service_id, lookups_key)
            .await?
        {
            Some(entry) => {
                if !entry.value.is_empty() {
                    return Err(XtError::PreimageNotSolicited(service_id));
                }
            }
            None => {
                return Err(XtError::PreimageNotSolicited(service_id));
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fr_common::Octets;
    use std::error::Error;

    /// Builds a sorted and unique preimages extrinsic at both limits, `N_P` entries holding `N_D` octets of preimage data in total.
    fn preimages_xt_at_limits() -> PreimagesXt {
        let preimage_data_len = MAX_PREIMAGE_DATA_SIZE_PER_EXTRINSIC / MAX_PREIMAGES_PER_EXTRINSIC;
        let items = (0..MAX_PREIMAGES_PER_EXTRINSIC)
            .map(|i| PreimagesXtEntry {
                service_id: 0,
                preimage_data: Octets::from_vec(vec![i as u8; preimage_data_len]),
            })
            .collect();
        PreimagesXt { items }
    }

    /// Adds one octet to the last entry of `extrinsic`, which takes an extrinsic at both limits one octet above `N_D`.
    fn add_one_preimage_data_octet(extrinsic: &mut PreimagesXt) {
        if let Some(entry) = extrinsic.items.last_mut() {
            entry.preimage_data.push(0);
        }
    }

    mod validate_limits_tests {
        use super::*;

        #[test]
        fn test_preimages_at_limits_are_valid() -> Result<(), Box<dyn Error>> {
            let extrinsic = preimages_xt_at_limits();
            assert_eq!(extrinsic.len(), MAX_PREIMAGES_PER_EXTRINSIC);
            assert_eq!(
                extrinsic.total_preimage_data_len(),
                MAX_PREIMAGE_DATA_SIZE_PER_EXTRINSIC
            );
            PreimagesXtValidator::validate_limits(&extrinsic)?;
            Ok(())
        }

        #[test]
        fn test_preimages_beyond_entry_limit_are_rejected() -> Result<(), Box<dyn Error>> {
            // An empty blob keeps the preimage data at `N_D`, so only the entry count exceeds its limit.
            let mut extrinsic = preimages_xt_at_limits();
            extrinsic.items.push(PreimagesXtEntry {
                service_id: 1,
                preimage_data: Octets::default(),
            });

            let result = PreimagesXtValidator::validate_limits(&extrinsic);
            assert!(
                matches!(result, Err(XtError::PreimagesEntryLimitExceeded(_, _))),
                "{result:?}"
            );
            Ok(())
        }

        #[test]
        fn test_preimages_beyond_data_size_limit_are_rejected() -> Result<(), Box<dyn Error>> {
            let mut extrinsic = preimages_xt_at_limits();
            add_one_preimage_data_octet(&mut extrinsic);

            let result = PreimagesXtValidator::validate_limits(&extrinsic);
            assert!(
                matches!(result, Err(XtError::PreimageDataSizeLimitExceeded(_, _))),
                "{result:?}"
            );
            Ok(())
        }
    }

    mod validate_tests {
        use super::*;
        use fr_common::LookupsKey;
        use fr_state::{
            cache::StateMut,
            test_utils::init_db_and_manager,
            types::{AccountLookupsEntry, AccountPreimagesEntry, Timeslot},
        };
        use tempfile::tempdir;

        fn preimages_xt_entry() -> PreimagesXtEntry {
            PreimagesXtEntry {
                service_id: 0,
                preimage_data: Octets::from_vec(vec![1, 2, 3]),
            }
        }

        fn lookups_key(entry: &PreimagesXtEntry) -> Result<LookupsKey, Box<dyn Error>> {
            Ok((
                hash::<Blake2b256>(&entry.preimage_data)?,
                entry.preimage_data_len() as u32,
            ))
        }

        #[tokio::test]
        async fn test_preimage_requested_in_prior_state_and_provided_in_block_is_valid(
        ) -> Result<(), Box<dyn Error>> {
            let temp_dir = tempdir()?;
            let (_header_db, state_manager) = init_db_and_manager(temp_dir.path().join("db"));
            let entry = preimages_xt_entry();
            let lookups_key = lookups_key(&entry)?;
            state_manager
                .add_account_lookups_entry(
                    entry.service_id,
                    lookups_key.clone(),
                    AccountLookupsEntry::default(),
                )
                .await?;
            state_manager.commit_dirty_cache().await?;

            // Accumulation in the block provides the preimage
            state_manager
                .with_mut_account_lookups_entry(
                    StateMut::Update,
                    entry.service_id,
                    lookups_key.clone(),
                    |lookups| lookups.value.try_push(Timeslot::new(1)),
                )
                .await?;
            state_manager
                .add_account_preimages_entry(
                    entry.service_id,
                    &lookups_key.0,
                    AccountPreimagesEntry::new(entry.preimage_data.clone()),
                )
                .await?;

            let validator = PreimagesXtValidator::new(Arc::new(state_manager));
            validator
                .validate(&PreimagesXt { items: vec![entry] })
                .await?;
            Ok(())
        }

        #[tokio::test]
        async fn test_preimage_requested_in_block_is_not_solicited() -> Result<(), Box<dyn Error>> {
            let temp_dir = tempdir()?;
            let (_header_db, state_manager) = init_db_and_manager(temp_dir.path().join("db"));
            let entry = preimages_xt_entry();

            // Accumulation in the block requests the preimage
            state_manager
                .add_account_lookups_entry(
                    entry.service_id,
                    lookups_key(&entry)?,
                    AccountLookupsEntry::default(),
                )
                .await?;

            let validator = PreimagesXtValidator::new(Arc::new(state_manager));
            let result = validator
                .validate(&PreimagesXt { items: vec![entry] })
                .await;
            assert!(
                matches!(result, Err(XtError::PreimageNotSolicited(_))),
                "{result:?}"
            );
            Ok(())
        }

        #[tokio::test]
        async fn test_preimages_beyond_data_size_limit_are_rejected() -> Result<(), Box<dyn Error>>
        {
            // The limits are checked before any state is read, so an empty state suffices.
            let temp_dir = tempdir()?;
            let (_header_db, state_manager) = init_db_and_manager(temp_dir.path().join("db"));
            let validator = PreimagesXtValidator::new(Arc::new(state_manager));
            let mut extrinsic = preimages_xt_at_limits();
            add_one_preimage_data_octet(&mut extrinsic);

            let result = validator.validate(&extrinsic).await;
            assert!(
                matches!(result, Err(XtError::PreimageDataSizeLimitExceeded(_, _))),
                "{result:?}"
            );
            Ok(())
        }
    }
}

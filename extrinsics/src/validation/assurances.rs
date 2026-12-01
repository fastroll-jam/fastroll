use crate::validation::error::XtError;
use fr_block::types::extrinsics::assurances::{AssurancesXt, AssurancesXtEntry};
use fr_codec::prelude::*;
use fr_common::{BlockHeaderHash, CoreIndex, CORE_COUNT, X_A};
use fr_crypto::{
    hash,
    signers::{ed25519::Ed25519Verifier, Verifier},
    Blake2b256,
};
use fr_state::manager::StateManager;
use std::{collections::HashSet, sync::Arc};

/// Validates contents of `AssurancesXt` type.
///
/// # Validation Rules
///
/// ## Assurer Index
/// - Each entry's `validator_index` must be below `|κ|`.
/// - It is checked before the other rules, since the extrinsic type bounds it.
///
/// ## Ordering
/// - Extrinsic entries must be ordered by `validator_index`.
///
/// ## Length Limit
/// - The length is at most `|κ|`, since assurer indices are unique and below `|κ|`.
///
/// ## Entry Validation
/// - `anchor_parent_hash`
///   - Each entry's `anchor_parent_hash` must match the parent hash of the current block header.
/// - `signature`
///   - Each entry's `signature` must be a valid Ed25519 signature of a message that includes the
///     parent hash and the `assuring_cores_bitvec`, signed by the public key corresponding to the `validator_index`.
/// - `assuring_cores_bitvec`
///   - The `assuring_cores_bitvec` must only have bits set for cores that have pending reports
///     awaiting availability.
pub struct AssurancesXtValidator {
    state_manager: Arc<StateManager>,
}

impl AssurancesXtValidator {
    pub fn new(state_manager: Arc<StateManager>) -> Self {
        Self { state_manager }
    }

    /// Validates the entire `AssurancesXt`.
    #[tracing::instrument(level = "debug", skip_all, name = "val_assurances_xt")]
    pub async fn validate(
        &self,
        extrinsic: &AssurancesXt,
        header_parent_hash: &BlockHeaderHash,
    ) -> Result<(), XtError> {
        if extrinsic.is_empty() {
            return Ok(());
        }

        // Check the assurer indices before the ordering
        let validator_count = self.state_manager.get_active_set_clean().await?.len(); // |κ|
        if extrinsic
            .iter()
            .any(|entry| entry.validator_index as usize >= validator_count)
        {
            return Err(XtError::InvalidValidatorIndex);
        }

        // Check if the entries are sorted
        if !extrinsic.as_ref().is_sorted() {
            return Err(XtError::AssurancesNotSorted);
        }

        // Duplicate validation of assurers' validator indices
        let mut assurers = HashSet::new();
        let no_duplicate_assurer = extrinsic
            .iter()
            .all(|entry| assurers.insert(entry.validator_index));
        if !no_duplicate_assurer {
            return Err(XtError::DuplicateAssurer);
        }

        // Validate each entry
        for entry in extrinsic.iter() {
            self.validate_entry(entry, header_parent_hash).await?;
        }

        Ok(())
    }

    /// Validates each `AssurancesXtEntry`.
    #[tracing::instrument(level = "debug", skip_all)]
    async fn validate_entry(
        &self,
        entry: &AssurancesXtEntry,
        header_parent_hash: &BlockHeaderHash,
    ) -> Result<(), XtError> {
        // Check the anchored parent hash
        if &entry.anchor_parent_hash != header_parent_hash {
            return Err(XtError::InvalidAssuranceParentHash(
                entry.anchor_parent_hash.encode_hex(),
                header_parent_hash.encode_hex(),
                entry.validator_index,
            ));
        }

        // Verify the signature
        let mut buf = vec![];
        header_parent_hash.encode_to(&mut buf)?;
        entry
            .assuring_cores_bitvec
            .encode_to_fixed(&mut buf, CORE_COUNT)?;
        let hash = hash::<Blake2b256>(&buf[..])?;
        let message = [X_A, hash.as_slice()].concat();

        let active_set = self.state_manager.get_active_set_clean().await?;
        let assurer_public_key = active_set
            .get_validator_ed25519_key(entry.validator_index)
            .ok_or(XtError::InvalidValidatorIndex)?;

        let ed25519_verifier = Ed25519Verifier::new(assurer_public_key.clone());
        ed25519_verifier
            .verify_message(&message, &entry.signature)
            .map_err(|_| XtError::InvalidAssuranceSignature(entry.validator_index))?;

        // Validate the assuring cores bit-vec
        let pending_reports = self.state_manager.get_pending_reports().await?;
        for (core_index, bit) in entry.assuring_cores_bitvec.iter().enumerate() {
            // Cannot assure availability of a core without a pending report
            if *bit && pending_reports.0[core_index].is_none() {
                return Err(XtError::NoPendingReportForCore(
                    core_index as CoreIndex,
                    entry.validator_index,
                ));
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fr_block::types::extrinsics::assurances::AssurancesXtEntries;
    use fr_common::ValidatorIndex;
    use fr_crypto::types::{Ed25519Sig, ValidatorKey, ValidatorKeySet, ValidatorKeys};
    use fr_state::{test_utils::init_db_and_manager, types::ActiveSet};
    use std::error::Error;
    use tempfile::tempdir;

    /// `|κ|`, the smallest set, which is below `MAX_VALIDATOR_COUNT` in every spec but `tiny`.
    const ACTIVE_VALIDATOR_COUNT: usize = 6;

    /// Builds an assurances extrinsic of one entry by `validator_index`, anchored to the zero hash and assuring no core.
    fn assurance_by(validator_index: ValidatorIndex) -> Result<AssurancesXt, Box<dyn Error>> {
        Ok(AssurancesXt {
            items: AssurancesXtEntries::try_from(vec![AssurancesXtEntry {
                anchor_parent_hash: BlockHeaderHash::default(),
                assuring_cores_bitvec: Default::default(),
                validator_index,
                signature: Ed25519Sig::default(),
            }])?,
        })
    }

    #[tokio::test]
    async fn test_assurer_index_at_active_validator_count_is_rejected() -> Result<(), Box<dyn Error>>
    {
        let temp_dir = tempdir()?;
        let (_header_db, state_manager) = init_db_and_manager(temp_dir.path().join("db"));
        let active_set =
            ValidatorKeys::try_from(vec![ValidatorKey::default(); ACTIVE_VALIDATOR_COUNT])?;
        state_manager
            .add_active_set(ActiveSet(ValidatorKeySet(active_set)))
            .await?;
        // The assurer indices are checked against the prior `κ`.
        state_manager.commit_dirty_cache().await?;
        let validator = AssurancesXtValidator::new(Arc::new(state_manager));
        // The parent hash differs from every anchor, so an index below `|κ|` fails the anchor check instead.
        let header_parent_hash = BlockHeaderHash::new([1; 32]);

        let last_assurer_index = (ACTIVE_VALIDATOR_COUNT - 1) as ValidatorIndex;
        let result = validator
            .validate(&assurance_by(last_assurer_index)?, &header_parent_hash)
            .await;
        assert!(
            matches!(result, Err(XtError::InvalidAssuranceParentHash(..))),
            "{result:?}"
        );

        let first_invalid_assurer_index = ACTIVE_VALIDATOR_COUNT as ValidatorIndex;
        let result = validator
            .validate(
                &assurance_by(first_invalid_assurer_index)?,
                &header_parent_hash,
            )
            .await;
        assert!(
            matches!(result, Err(XtError::InvalidValidatorIndex)),
            "{result:?}"
        );
        Ok(())
    }
}

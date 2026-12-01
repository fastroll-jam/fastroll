use fr_crypto::types::{ValidatorKey, ValidatorKeySet, ValidatorKeys};
use serde::{Deserialize, Serialize};

/// Genesis validator key set which could be loaded from external files via `serde`
#[derive(Serialize, Deserialize, Debug, Clone)]
pub(crate) struct GenesisValidatorKeySet(Vec<ValidatorKey>);

impl GenesisValidatorKeySet {
    /// Keeps the first `validator_count` validators of the set.
    pub(crate) fn truncate(&mut self, validator_count: usize) {
        self.0.truncate(validator_count);
    }
}

impl From<GenesisValidatorKeySet> for ValidatorKeySet {
    fn from(value: GenesisValidatorKeySet) -> Self {
        Self(ValidatorKeys::try_from(value.0).expect("Invalid validators key count"))
    }
}

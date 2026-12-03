use crate::{error::CryptoError, types::*};
use ark_vrf::{reexports::ark_ec::AffineRepr, suites::bandersnatch, CanonicalDeserializeExact};
use bandersnatch::Public;
use fr_common::ByteEncodable;
use tracing::instrument;

/// Converts `ValidatorKeySet` type into `Vec<Public>` type.
///
/// The padding point replaces each key that does not decode to a curve point.
/// The padding point also replaces the identity key, which `ark-vrf` rejects as a ring member. Draft 37 of the Bandersnatch VRF specification states this rule, and draft 35 does not cover the identity key.
#[instrument(level = "debug", skip_all, name = "construct_ring")]
pub(crate) fn validator_set_to_bandersnatch_ring(
    validator_set: &ValidatorKeySet,
) -> Result<Vec<Public>, CryptoError> {
    let mut public_keys = vec![];
    validator_set.iter().for_each(|validator_key| {
        let pk =
            Public::deserialize_compressed_unchecked_exact(validator_key.bandersnatch.as_slice())
                .ok()
                .filter(|pk| !pk.point().is_zero())
                .unwrap_or_else(Public::padding);
        public_keys.push(pk);
    });
    Ok(public_keys)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traits::SecretKey;
    use std::error::Error;

    /// The identity `(0, 1)`.
    const IDENTITY: &str = "0x0100000000000000000000000000000000000000000000000000000000000000";
    /// A curve point of large order outside the prime subgroup, a validator key of the jam-fuzzing 0.8.0 trace `1793725550_1652`.
    const KEY_OUTSIDE_PRIME_SUBGROUP: &str =
        "0x774a59cf20bbc8f00c78aaa85b369c78e86478ce6f0331d4d46497b65690aabf";

    fn ring_from_bandersnatch_keys(
        bandersnatch_keys: &[BandersnatchPubKey],
    ) -> Result<Vec<Public>, Box<dyn Error>> {
        let validator_keys = bandersnatch_keys
            .iter()
            .map(|bandersnatch| ValidatorKey {
                bandersnatch: bandersnatch.clone(),
                ..Default::default()
            })
            .collect::<Vec<_>>();
        let validator_set = ValidatorKeySet(ValidatorKeys::try_from(validator_keys)?);
        Ok(validator_set_to_bandersnatch_ring(&validator_set)?)
    }

    #[test]
    fn test_ring_replaces_undecodable_and_identity_keys_with_padding() -> Result<(), Box<dyn Error>>
    {
        let valid_key = BandersnatchSecretKey::from_seed(&[0; 32])?.public_key()?;

        assert_eq!(
            ring_from_bandersnatch_keys(&[
                ValidatorKey::NULL.bandersnatch,
                BandersnatchPubKey::from_hex(IDENTITY)?,
                valid_key.clone(),
            ])?,
            [
                Public::padding(),
                Public::padding(),
                Public::deserialize_compressed_exact(valid_key.as_slice())?,
            ]
        );
        Ok(())
    }

    #[test]
    fn test_ring_keeps_key_outside_prime_subgroup() -> Result<(), Box<dyn Error>> {
        let key = BandersnatchPubKey::from_hex(KEY_OUTSIDE_PRIME_SUBGROUP)?;
        let point = Public::deserialize_compressed_unchecked_exact(key.as_slice())?;

        assert_eq!(ring_from_bandersnatch_keys(&[key])?, [point]);
        Ok(())
    }
}

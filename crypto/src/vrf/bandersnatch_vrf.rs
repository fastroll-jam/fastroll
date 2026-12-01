use crate::{
    error::CryptoError,
    types::*,
    vrf::{
        ring::validator_set_to_bandersnatch_ring,
        vrf_core::{
            IetfVrfProverCore, IetfVrfVerifierCore, RingVrfProverCore, RingVrfVerifierCore,
        },
    },
};
use ark_vrf::{reexports::ark_serialize::CanonicalDeserialize, Public, Secret};
use fr_common::{ByteArray, ByteEncodable, Hash32, ValidatorIndex};
use tracing::instrument;

pub struct VrfProver {
    core: IetfVrfProverCore,
}

impl VrfProver {
    pub fn from_secret_key(secret_key: &BandersnatchSecretKey) -> Result<Self, CryptoError> {
        let sk = Secret::deserialize_compressed_unchecked(secret_key.as_slice())?;
        Ok(Self {
            core: IetfVrfProverCore::new(sk),
        })
    }

    pub fn from_seed(seed: &[u8]) -> Self {
        Self {
            core: IetfVrfProverCore::from_seed(seed),
        }
    }

    pub fn sign_vrf(&self, context: &[u8], message: &[u8]) -> Result<BandersnatchSig, CryptoError> {
        let sig = BandersnatchSig::from_slice(&self.core.ietf_vrf_sign(context, message)?)?;
        Ok(sig)
    }
}

pub struct VrfVerifier;
impl VrfVerifier {
    pub fn verify_vrf(
        context: &[u8],
        message: &[u8],
        signature: &BandersnatchSig,
        public_key: &BandersnatchPubKey,
    ) -> Result<Hash32, CryptoError> {
        IetfVrfVerifierCore::ietf_vrf_verify(
            context,
            message,
            signature.as_slice(),
            Public::deserialize_compressed_unchecked(public_key.as_slice())
                .map_err(|_| CryptoError::BandersnatchDecodeError)?,
        )
        .map(Hash32::new)
    }
}

pub struct RingVrfProver {
    core: RingVrfProverCore,
}

impl RingVrfProver {
    pub fn from_secret_key(
        author_index: ValidatorIndex,
        validator_set: ValidatorKeySet,
        secret_key: &BandersnatchSecretKey,
    ) -> Result<Self, CryptoError> {
        let ring = validator_set_to_bandersnatch_ring(&validator_set)?;
        let prover = author_index as usize;
        let secret = Secret::deserialize_compressed_unchecked(secret_key.as_slice())?;

        Ok(Self {
            core: RingVrfProverCore::new(ring, prover, secret),
        })
    }

    pub fn from_seed(
        author_index: ValidatorIndex,
        validator_set: ValidatorKeySet,
        seed: &[u8],
    ) -> Result<Self, CryptoError> {
        let ring = validator_set_to_bandersnatch_ring(&validator_set)?;
        let prover = author_index as usize;
        Ok(Self {
            core: RingVrfProverCore::from_seed(ring, prover, seed),
        })
    }

    pub fn sign_ring_vrf(
        &self,
        context: &[u8],
        message: &[u8],
    ) -> Result<BandersnatchRingVrfSig, CryptoError> {
        Ok(BandersnatchRingVrfSig(Box::new(ByteArray::from_slice(
            &self.core.ring_vrf_sign(context, message)?,
        )?)))
    }
}

#[derive(Clone)]
pub struct RingVrfVerifier {
    core: RingVrfVerifierCore,
}

impl RingVrfVerifier {
    pub fn new(validator_set: &ValidatorKeySet) -> Result<Self, CryptoError> {
        let ring = validator_set_to_bandersnatch_ring(validator_set)?;
        Ok(Self {
            core: RingVrfVerifierCore::new(ring)?,
        })
    }

    /// Computes Bandersnatch Ring Root from the known validator set (ring)
    pub fn compute_ring_root(&self) -> Result<BandersnatchRingRoot, CryptoError> {
        self.core.compute_ring_root()
    }

    #[instrument(level = "debug", skip_all, name = "verify_ring_vrf")]
    pub fn verify_ring_vrf(
        &self,
        context: &[u8],
        message: &[u8],
        signature: &BandersnatchRingVrfSig,
    ) -> Result<Hash32, CryptoError> {
        self.core
            .ring_vrf_verify(context, message, signature.as_slice())
            .map(Hash32::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traits::SecretKey;
    use fr_common::MAX_VALIDATOR_COUNT;
    use std::error::Error;

    const CONTEXT: &[u8] = b"ring vrf context";
    const MESSAGE: &[u8] = b"ring vrf message";

    /// Returns the Bandersnatch key seed of the validator at `validator_index`.
    fn validator_seed(validator_index: usize) -> [u8; 4] {
        (validator_index as u32).to_le_bytes()
    }

    /// Builds a set of `validator_count` validators whose Bandersnatch keys come from `validator_seed`.
    fn validator_set_from_seeds(validator_count: usize) -> Result<ValidatorKeySet, Box<dyn Error>> {
        let validator_keys = (0..validator_count)
            .map(|validator_index| {
                let secret_key =
                    BandersnatchSecretKey::from_seed(&validator_seed(validator_index))?;
                Ok(ValidatorKey {
                    bandersnatch: secret_key.public_key()?,
                    ..Default::default()
                })
            })
            .collect::<Result<Vec<_>, CryptoError>>()?;
        Ok(ValidatorKeySet(ValidatorKeys::try_from(validator_keys)?))
    }

    /// Signs with the last validator of a ring of `validator_count` validators, and verifies the signature against that ring.
    fn assert_ring_vrf_round_trip(validator_count: usize) -> Result<(), Box<dyn Error>> {
        let validator_set = validator_set_from_seeds(validator_count)?;
        let prover_index = validator_count - 1;
        let prover = RingVrfProver::from_seed(
            prover_index as ValidatorIndex,
            validator_set.clone(),
            &validator_seed(prover_index),
        )?;
        let signature = prover.sign_ring_vrf(CONTEXT, MESSAGE)?;

        let verifier = RingVrfVerifier::new(&validator_set)?;
        verifier.verify_ring_vrf(CONTEXT, MESSAGE, &signature)?;
        assert!(verifier
            .verify_ring_vrf(CONTEXT, b"another message", &signature)
            .is_err());
        Ok(())
    }

    #[test]
    fn test_ring_vrf_round_trip_with_six_validators() -> Result<(), Box<dyn Error>> {
        assert_ring_vrf_round_trip(6)
    }

    #[test]
    fn test_ring_vrf_round_trip_with_max_validator_count() -> Result<(), Box<dyn Error>> {
        assert_ring_vrf_round_trip(MAX_VALIDATOR_COUNT)
    }
}

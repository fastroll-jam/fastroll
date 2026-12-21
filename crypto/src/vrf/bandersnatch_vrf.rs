use crate::{
    error::CryptoError,
    types::*,
    vrf::{
        ring::validator_set_to_bandersnatch_ring,
        vrf_core::{
            RingVrfProverCore, RingVrfVerifierCore, ThinVrfProverCore, ThinVrfVerifierCore,
        },
    },
};
use ark_vrf::{
    suites::bandersnatch::{PublicKey, SecretKey},
    CanonicalDeserializeExact,
};
use fr_common::{ByteArray, ByteEncodable, Hash32, ValidatorIndex};
use tracing::instrument;

pub struct VrfProver {
    core: ThinVrfProverCore,
}

impl VrfProver {
    pub fn from_secret_key(secret_key: &BandersnatchSecretKey) -> Result<Self, CryptoError> {
        let sk = SecretKey::deserialize_compressed_exact(secret_key.as_slice())?;
        Ok(Self {
            core: ThinVrfProverCore::new(sk),
        })
    }

    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            core: ThinVrfProverCore::from_seed(seed),
        }
    }

    pub fn sign_vrf(&self, context: &[u8], message: &[u8]) -> Result<BandersnatchSig, CryptoError> {
        let sig = BandersnatchSig::from_slice(&self.core.thin_vrf_sign(context, message)?)?;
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
        ThinVrfVerifierCore::thin_vrf_verify(
            context,
            message,
            signature.as_slice(),
            PublicKey::deserialize_compressed_exact(public_key.as_slice())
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
        let secret = SecretKey::deserialize_compressed_exact(secret_key.as_slice())?;

        Ok(Self {
            core: RingVrfProverCore::new(ring, prover, secret),
        })
    }

    pub fn from_seed(
        author_index: ValidatorIndex,
        validator_set: ValidatorKeySet,
        seed: &[u8; 32],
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
    fn validator_seed(validator_index: usize) -> [u8; 32] {
        let mut seed = [0; 32];
        seed[..4].copy_from_slice(&(validator_index as u32).to_le_bytes());
        seed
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

    /// Vector 6 of the Thin VRF test vectors in the Bandersnatch VRF specification.
    #[test]
    fn test_thin_vrf_matches_spec_vector() -> Result<(), Box<dyn Error>> {
        let secret_key = BandersnatchSecretKey::from_hex(
            "0x04d3da92994eb327893f747b5aee14f82353ca88f909585b492ac6124c52da07",
        )?;
        let public_key = BandersnatchPubKey::from_hex(
            "0x6be56f1a0c32af7ff857e278dc9a0dfeaf724b5961ab0a0147663f77d3e0dfb4",
        )?;
        let context = b"Bandersnatch vector";
        let message = [0x1f, 0x42];
        let expected_signature = BandersnatchSig::from_hex(concat!(
            "0x",
            "a99080c7bb9f8f4ccf68aa2cc8a946b03dbf07735564a5102009f2c8e5013bd2",
            "d415fcd6eff582440fab9c62819b3bb82dd7158a2faf0465512aa095e9e885c2",
            "f2f59942f122f9566576ff9cfffbc803f1229881044aa69cca96193106b08c0c",
        ))?;
        let expected_output_hash =
            Hash32::from_hex("0xd52ea29fddc6c87f38e5d56ef2f5af434f90f28e8e122dd99284076b57d29997")?;

        assert_eq!(secret_key.public_key()?, public_key);
        assert_eq!(
            VrfProver::from_secret_key(&secret_key)?.sign_vrf(context, &message)?,
            expected_signature
        );
        assert_eq!(
            VrfVerifier::verify_vrf(context, &message, &expected_signature, &public_key)?,
            expected_output_hash
        );
        assert!(VrfVerifier::verify_vrf(
            context,
            b"another message",
            &expected_signature,
            &public_key
        )
        .is_err());
        Ok(())
    }

    #[test]
    fn test_thin_vrf_rejects_public_key_outside_prime_subgroup() -> Result<(), Box<dyn Error>> {
        // The public key of the all-zero seed, moved outside the prime subgroup by adding the point `(0, -1)` of order 2.
        let public_key = BandersnatchPubKey::from_hex(
            "0x2209727ea6d7e3c118fd96728ddcc792fdf94f39442f39ccf574e66235797e5b",
        )?;
        let context = b"vrf context";
        let message = [2];
        let signature = BandersnatchSig::from_hex(concat!(
            "0x",
            "9634ad45319d6cfa31e88f0adba382c15466c2c412f3abf437df26b83c141f9a",
            "7811fd47036fbe857b9729172f96b685fae602cbcab8b47731779aebbace3e5e",
            "be429739ea48b08ddad1759729334c6dd5f3418ae69febcc8b3ddc7413c4fd06",
        ))?;

        // Only the validation of the public key rejects the signature.
        ThinVrfVerifierCore::thin_vrf_verify(
            context,
            &message,
            signature.as_slice(),
            PublicKey::deserialize_compressed_unchecked_exact(public_key.as_slice())?,
        )?;
        assert!(matches!(
            VrfVerifier::verify_vrf(context, &message, &signature, &public_key),
            Err(CryptoError::BandersnatchDecodeError)
        ));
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

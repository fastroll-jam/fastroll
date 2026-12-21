//! # Attribution Notice
//!
//! This module is based on the [bandersnatch-vrf-spec](https://github.com/davxy/bandersnatch-vrf-spec)
//! repository, with modifications as needed.
use crate::{error::CryptoError, types::BandersnatchRingRoot};
use ark_vrf::{
    reexports::ark_serialize::{self, CanonicalDeserialize, CanonicalSerialize},
    suites::bandersnatch,
    CanonicalDeserializeExact,
};
use bandersnatch::{
    Input, IoPair, Output, PcsParams, PublicKey, RingCommitment, RingProof, RingSetup, SecretKey,
    ThinProof,
};
use fr_common::MAX_VALIDATOR_COUNT;
use tracing::instrument;

/// Number of keys a ring has to hold.
/// It sets the domain size `|D|` of the ring proof, which is 512 for the `tiny` and `fuzz` specs, and 2048 for the `full` spec as in the Bandersnatch VRF specification.
pub const RING_SIZE: usize = MAX_VALIDATOR_COUNT;

/// Thin VRF signature, which a verifier decodes with the checked `deserialize_compressed_exact`.
/// The Bandersnatch VRF specification requires the validation of its points against the prime subgroup.
#[derive(CanonicalSerialize, CanonicalDeserialize)]
struct ThinVrfSignature {
    output: Output,
    proof: ThinProof,
}

/// Ring VRF signature, which a verifier also decodes with the checked `deserialize_compressed_exact`.
#[derive(CanonicalSerialize, CanonicalDeserialize)]
struct RingVrfSignature {
    output: Output,
    // This contains both the Pedersen proof and actual ring proof.
    proof: RingProof,
}

/// Hashes the VRF output point, which both signature types encode first. The proof is neither decoded nor verified.
pub(crate) fn signature_output_hash(signature: &[u8]) -> Result<[u8; 32], CryptoError> {
    Ok(Output::deserialize_compressed(signature)?.hash())
}

fn ring_setup() -> Result<&'static RingSetup, CryptoError> {
    use std::sync::OnceLock;
    static SETUP: OnceLock<Result<RingSetup, String>> = OnceLock::new();
    let setup = SETUP.get_or_init(|| {
        let buf = include_bytes!("../../data/zcash-srs-2-11-uncompressed.bin");
        let pcs_params = PcsParams::deserialize_uncompressed_unchecked(&mut &buf[..])
            .map_err(|e| format!("Failed to deserialize PCS params: {e}"))?;
        RingSetup::from_pcs_params(RING_SIZE, pcs_params)
            .map_err(|e| format!("Failed to construct ring setup from PCS params: {e}"))
    });

    setup.as_ref().map_err(|message| {
        tracing::error!("{message}");
        CryptoError::RingContextResourceError
    })
}

fn vrf_input_point(vrf_input_data: &[u8]) -> Result<Input, CryptoError> {
    Input::new(vrf_input_data).map_err(|_| CryptoError::InvalidVrfInput)
}

/// Thin VRF prover actor.
pub(crate) struct ThinVrfProverCore {
    secret: SecretKey,
}

impl ThinVrfProverCore {
    pub(crate) fn new(secret: SecretKey) -> Self {
        Self { secret }
    }

    pub(crate) fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            secret: SecretKey::from_seed(*seed),
        }
    }

    /// Non-Anonymous VRF signature.
    ///
    /// Used for ticket claiming during block production.
    /// Not used with Safrole test vectors.
    ///
    /// Returns 96-octet sequence.
    pub(crate) fn thin_vrf_sign(
        &self,
        vrf_input_data: &[u8],
        aux_data: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let io = self.secret.io_pair(vrf_input_point(vrf_input_data)?);
        let proof = ThinProof::prove(io, aux_data, &self.secret);

        let signature = ThinVrfSignature {
            output: io.output,
            proof,
        };
        let mut buf = Vec::new();
        signature.serialize_compressed(&mut buf)?;
        Ok(buf)
    }
}

/// Ring VRF prover actor.
pub(crate) struct RingVrfProverCore {
    prover_idx: usize,
    secret: SecretKey,
    ring: Vec<PublicKey>,
}

impl RingVrfProverCore {
    pub(crate) fn new(ring: Vec<PublicKey>, prover_idx: usize, secret: SecretKey) -> Self {
        Self {
            prover_idx,
            secret,
            ring,
        }
    }

    pub(crate) fn from_seed(ring: Vec<PublicKey>, prover_idx: usize, seed: &[u8; 32]) -> Self {
        Self {
            prover_idx,
            secret: SecretKey::from_seed(*seed),
            ring,
        }
    }

    /// Anonymous VRF signature.
    ///
    /// Used for tickets submission.
    ///
    /// Returns 784-octet sequence.
    pub(crate) fn ring_vrf_sign(
        &self,
        vrf_input_data: &[u8],
        aux_data: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let io = self.secret.io_pair(vrf_input_point(vrf_input_data)?);

        // Proof construction
        let setup = ring_setup()?;
        let prover_key = setup.prover_key(&self.ring)?;
        let prover = setup
            .ring_context()
            .ring_prover(prover_key, self.prover_idx);
        let proof = RingProof::prove(io, aux_data, &self.secret, &prover);

        let signature = RingVrfSignature {
            output: io.output,
            proof,
        };
        let mut buf = Vec::new();
        signature.serialize_compressed(&mut buf)?;
        Ok(buf)
    }
}

/// Thin VRF verifier actor.
pub(crate) struct ThinVrfVerifierCore;
impl ThinVrfVerifierCore {
    /// Non-Anonymous VRF signature verification.
    ///
    /// Used for ticket claim verification during block import.
    /// Not used with Safrole test vectors.
    ///
    /// On success returns the VRF output hash.
    pub(crate) fn thin_vrf_verify(
        vrf_input_data: &[u8],
        aux_data: &[u8],
        signature: &[u8],
        public: PublicKey,
    ) -> Result<[u8; 32], CryptoError> {
        let signature = ThinVrfSignature::deserialize_compressed_exact(signature)?;

        let io = IoPair {
            input: vrf_input_point(vrf_input_data)?,
            output: signature.output,
        };

        if signature.proof.verify(io, aux_data, &public).is_err() {
            tracing::error!("VRF signature verification failure");
            return Err(CryptoError::VrfVerificationFailed);
        }
        tracing::trace!("VRF signature verified");

        // `Y` hashed value; this is the actual value used as ticket-id/score
        // NOTE: as far as vrf_input_data is the same, this matches the one produced
        // using the ring-vrf (regardless of aux_data).
        let vrf_output_hash = io.output.hash();
        tracing::trace!("vrf-output-hash: {}", hex::encode(vrf_output_hash));
        Ok(vrf_output_hash)
    }
}

/// Ring VRF verifier actor (Ring and its commitment).
#[derive(Clone)]
pub(crate) struct RingVrfVerifierCore {
    pub(crate) commitment: RingCommitment,
    #[allow(dead_code)]
    ring: Vec<PublicKey>,
}

impl RingVrfVerifierCore {
    pub(crate) fn new(ring: Vec<PublicKey>) -> Result<Self, CryptoError> {
        let verifier_key = ring_setup()?.verifier_key(&ring)?;
        let commitment = verifier_key.commitment(); // The Ring Root
        Ok(Self { ring, commitment })
    }

    #[instrument(level = "debug", skip_all, name = "compute_ring_root")]
    pub(crate) fn compute_ring_root(&self) -> Result<BandersnatchRingRoot, CryptoError> {
        let commitment = self.commitment.clone();
        let mut bytes: Vec<u8> = vec![];
        commitment
            .serialize_compressed(&mut bytes)
            .map_err(CryptoError::SerializationError)?;
        bytes
            .try_into()
            .map(BandersnatchRingRoot::new)
            .map_err(|_| CryptoError::RingRootError)
    }

    /// Anonymous VRF signature verification.
    ///
    /// Used for tickets verification.
    ///
    /// On success returns the VRF output hash.
    pub(crate) fn ring_vrf_verify(
        &self,
        vrf_input_data: &[u8],
        aux_data: &[u8],
        signature: &[u8],
    ) -> Result<[u8; 32], CryptoError> {
        let signature = RingVrfSignature::deserialize_compressed_exact(signature)?;

        let io = IoPair {
            input: vrf_input_point(vrf_input_data)?,
            output: signature.output,
        };

        let setup = ring_setup()?;

        let verifier_key = setup.verifier_key_from_commitment(self.commitment.clone());
        let verifier = setup.ring_context().ring_verifier(verifier_key);
        if signature.proof.verify(io, aux_data, &verifier).is_err() {
            tracing::error!("Ring signature verification failure");
            return Err(CryptoError::VrfVerificationFailed);
        }
        tracing::trace!("Ring signature verified");

        // `Y` hashed value; the actual value used as ticket-id/score
        let vrf_output_hash = io.output.hash();
        tracing::trace!("vrf-output-hash: {}", hex::encode(vrf_output_hash));
        Ok(vrf_output_hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bandersnatch::AffinePoint;
    use std::error::Error;

    const CONTEXT: &[u8] = b"vrf context";

    /// Builds an I/O pair of `secret` whose output is outside the prime subgroup, by adding the point `(0, -1)` of order 2.
    fn io_with_output_outside_prime_subgroup(secret: &SecretKey) -> Result<IoPair, CryptoError> {
        let input = vrf_input_point(CONTEXT)?;
        let output = secret.output(input).into_affine();
        let outside_subgroup = AffinePoint::new_unchecked(-output.x, -output.y);
        let encoded = encode(&outside_subgroup)?;
        Ok(IoPair {
            input,
            output: Output::deserialize_compressed_unchecked(encoded.as_slice())?,
        })
    }

    fn encode(signature: &impl CanonicalSerialize) -> Result<Vec<u8>, CryptoError> {
        let mut buf = Vec::new();
        signature.serialize_compressed(&mut buf)?;
        Ok(buf)
    }

    #[test]
    fn test_thin_vrf_rejects_output_outside_prime_subgroup() -> Result<(), Box<dyn Error>> {
        let secret = SecretKey::from_seed([0; 32]);
        let io = io_with_output_outside_prime_subgroup(&secret)?;

        // Take a proof that only the validation of the output rejects.
        let (message, proof) = (0..u8::MAX)
            .map(|message| ([message], ThinProof::prove(io, [message], &secret)))
            .find(|(message, proof)| proof.verify(io, message, &secret.public_key()).is_ok())
            .ok_or("No proof verifies without the validation of the output")?;
        let signature = encode(&ThinVrfSignature {
            output: io.output,
            proof,
        })?;

        assert!(ThinVrfVerifierCore::thin_vrf_verify(
            CONTEXT,
            &message,
            &signature,
            secret.public_key()
        )
        .is_err());
        Ok(())
    }

    #[test]
    fn test_ring_vrf_rejects_output_outside_prime_subgroup() -> Result<(), Box<dyn Error>> {
        let secret = SecretKey::from_seed([0; 32]);
        let io = io_with_output_outside_prime_subgroup(&secret)?;
        let ring = vec![secret.public_key()];
        let (prover_key, verifier_key) = ring_setup()?.keys(&ring)?;
        let ring_context = ring_setup()?.ring_context();
        let prover = ring_context.ring_prover(prover_key, 0);
        let verifier = ring_context.ring_verifier(verifier_key);

        // Take a proof that only the validation of the output rejects.
        let (message, proof) = (0..u8::MAX)
            .map(|message| ([message], RingProof::prove(io, [message], &secret, &prover)))
            .find(|(message, proof)| proof.verify(io, message, &verifier).is_ok())
            .ok_or("No proof verifies without the validation of the output")?;
        let signature = encode(&RingVrfSignature {
            output: io.output,
            proof,
        })?;

        assert!(RingVrfVerifierCore::new(ring)?
            .ring_vrf_verify(CONTEXT, &message, &signature)
            .is_err());
        Ok(())
    }
}

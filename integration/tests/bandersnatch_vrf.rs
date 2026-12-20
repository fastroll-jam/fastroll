//! Bandersnatch VRF conformance tests on the jam-crypto vectors of suite `Bandersnatch-SHA512-ELL2-v1`.
//! The Graypaper uses the Thin VRF for block seals and the Ring VRF for tickets.
mod bandersnatch_vrf {
    use fr_common::{ByteEncodable, Hash32, ValidatorIndex};
    use fr_crypto::{
        traits::SecretKey,
        types::{
            BandersnatchPubKey, BandersnatchRingRoot, BandersnatchRingVrfSig,
            BandersnatchSecretKey, BandersnatchSig, ValidatorKey, ValidatorKeySet, ValidatorKeys,
        },
        vrf::bandersnatch_vrf::{RingVrfProver, RingVrfVerifier, VrfProver, VrfVerifier},
    };
    use serde::{de::DeserializeOwned, Deserialize};
    use std::{error::Error, path::PathBuf};

    const THIN_VECTORS_PATH: &str =
        "jam-crypto/bandersnatch/vectors/bandersnatch_sha-512_ell2_thin.json";
    const RING_VECTORS_PATH: &str =
        "jam-crypto/bandersnatch/vectors/bandersnatch_sha-512_ell2_ring.json";

    /// Fields that both vector kinds share, as hex strings without the `0x` prefix.
    #[derive(Deserialize)]
    struct VrfVectorCommon {
        /// Name of the vector (e.g. `bandersnatch_sha-512_ell2_thin - vector-1`)
        comment: String,
        sk: String,
        pk: String,
        /// VRF input data, the `context` of FastRoll's signers
        alpha: String,
        /// Additional data, the `message` of FastRoll's signers
        ad: String,
        /// VRF output point, which a signature encodes first
        gamma: String,
        /// VRF output hash `Y`
        beta: String,
    }

    /// Thin VRF vector, whose proof is `proof_r` and `proof_s` in this order.
    #[derive(Deserialize)]
    struct ThinVrfVector {
        #[serde(flatten)]
        common: VrfVectorCommon,
        proof_r: String,
        proof_s: String,
    }

    /// Ring VRF vector, whose proof is the Pedersen proof (`proof_pk_com` to `proof_sb`) and then `ring_proof`.
    #[derive(Deserialize)]
    struct RingVrfVector {
        #[serde(flatten)]
        common: VrfVectorCommon,
        proof_pk_com: String,
        proof_r: String,
        proof_ok: String,
        proof_s: String,
        proof_sb: String,
        ring_proof: String,
        /// Concatenated public keys of the ring, which holds the signer `pk`
        ring_pks: String,
        /// Ring commitment of `ring_pks`, the Bandersnatch ring root
        ring_pks_com: String,
    }

    fn load_vectors<T: DeserializeOwned>(path: &str) -> Result<Vec<T>, Box<dyn Error>> {
        let full_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(path);
        Ok(serde_json::from_str(&std::fs::read_to_string(full_path)?)?)
    }

    /// Fields that both vector kinds share, decoded.
    struct DecodedVrfVectorCommon {
        secret_key: BandersnatchSecretKey,
        public_key: BandersnatchPubKey,
        alpha: Vec<u8>,
        ad: Vec<u8>,
        beta: Hash32,
    }

    /// Decodes the fields that both vector kinds share, and checks that the secret key derives `pk`.
    fn decode_common(vector: &VrfVectorCommon) -> Result<DecodedVrfVectorCommon, Box<dyn Error>> {
        let decoded = DecodedVrfVectorCommon {
            secret_key: BandersnatchSecretKey::from_hex(&vector.sk)?,
            public_key: BandersnatchPubKey::from_hex(&vector.pk)?,
            alpha: hex::decode(&vector.alpha)?,
            ad: hex::decode(&vector.ad)?,
            beta: Hash32::from_hex(&vector.beta)?,
        };
        assert_eq!(
            decoded.secret_key.public_key()?,
            decoded.public_key,
            "{}",
            vector.comment
        );
        Ok(decoded)
    }

    /// Returns additional data other than `ad`, under which no proof of a vector verifies.
    fn other_additional_data(ad: &[u8]) -> Vec<u8> {
        [ad, b"other"].concat()
    }

    /// Builds the validator set whose Bandersnatch keys are the ring keys of a vector, in their order.
    fn validator_set_of_ring(ring_pks: &str) -> Result<ValidatorKeySet, Box<dyn Error>> {
        let validator_keys = hex::decode(ring_pks)?
            .chunks(32)
            .map(|bandersnatch_key| {
                Ok(ValidatorKey {
                    bandersnatch: BandersnatchPubKey::from_slice(bandersnatch_key)?,
                    ..Default::default()
                })
            })
            .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
        Ok(ValidatorKeySet(ValidatorKeys::try_from(validator_keys)?))
    }

    /// Checks the signature of each vector, and that FastRoll signs the same bytes, since a Thin VRF proof is deterministic.
    #[test]
    fn test_thin_vrf_vectors() -> Result<(), Box<dyn Error>> {
        for vector in load_vectors::<ThinVrfVector>(THIN_VECTORS_PATH)? {
            let common = &vector.common;
            let DecodedVrfVectorCommon {
                secret_key,
                public_key,
                alpha,
                ad,
                beta,
            } = decode_common(common)?;
            let signature = BandersnatchSig::from_hex(&format!(
                "{}{}{}",
                common.gamma, vector.proof_r, vector.proof_s
            ))?;

            assert_eq!(
                VrfVerifier::verify_vrf(&alpha, &ad, &signature, &public_key)?,
                beta,
                "{}",
                common.comment
            );
            assert!(
                VrfVerifier::verify_vrf(
                    &alpha,
                    &other_additional_data(&ad),
                    &signature,
                    &public_key
                )
                .is_err(),
                "{}",
                common.comment
            );
            assert_eq!(
                VrfProver::from_secret_key(&secret_key)?.sign_vrf(&alpha, &ad)?,
                signature,
                "{}",
                common.comment
            );
        }
        Ok(())
    }

    /// Checks the ring root and the signature of each vector, and that a signature FastRoll makes for the vector's signer verifies under that ring root.
    /// FastRoll's ring proof uses random blinding, so its bytes differ from the vector's.
    #[test]
    #[cfg_attr(
        any(feature = "tiny", feature = "fuzz"),
        ignore = "The ring commitment and proof of the vectors use the domain `|D| = 2048` of the `full` spec"
    )]
    fn test_ring_vrf_vectors() -> Result<(), Box<dyn Error>> {
        for vector in load_vectors::<RingVrfVector>(RING_VECTORS_PATH)? {
            let common = &vector.common;
            let DecodedVrfVectorCommon {
                secret_key,
                public_key,
                alpha,
                ad,
                beta,
            } = decode_common(common)?;
            let validator_set = validator_set_of_ring(&vector.ring_pks)?;
            let signer_index = validator_set
                .iter()
                .position(|validator_key| validator_key.bandersnatch == public_key)
                .ok_or("The ring does not hold the signer")?;
            let signature = BandersnatchRingVrfSig::from_hex(&format!(
                "{}{}{}{}{}{}{}",
                common.gamma,
                vector.proof_pk_com,
                vector.proof_r,
                vector.proof_ok,
                vector.proof_s,
                vector.proof_sb,
                vector.ring_proof
            ))?;

            let verifier = RingVrfVerifier::new(&validator_set)?;
            assert_eq!(
                verifier.compute_ring_root()?,
                BandersnatchRingRoot::from_hex(&vector.ring_pks_com)?,
                "{}",
                common.comment
            );
            assert_eq!(
                verifier.verify_ring_vrf(&alpha, &ad, &signature)?,
                beta,
                "{}",
                common.comment
            );
            assert!(
                verifier
                    .verify_ring_vrf(&alpha, &other_additional_data(&ad), &signature)
                    .is_err(),
                "{}",
                common.comment
            );

            let fastroll_signature = RingVrfProver::from_secret_key(
                signer_index as ValidatorIndex,
                validator_set,
                &secret_key,
            )?
            .sign_ring_vrf(&alpha, &ad)?;
            assert_eq!(
                verifier.verify_ring_vrf(&alpha, &ad, &fastroll_signature)?,
                beta,
                "{}",
                common.comment
            );
        }
        Ok(())
    }
}

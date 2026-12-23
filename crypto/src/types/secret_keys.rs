use crate::{
    error::CryptoError,
    impl_byte_encodable,
    traits::SecretKey,
    types::{public_keys::BandersnatchPubKey, Ed25519PubKey},
};
use ark_vrf::{
    reexports::ark_serialize::CanonicalSerialize, suites::bandersnatch::SecretKey as ArkSecret,
    CanonicalDeserializeExact,
};
use fr_common::{ByteArray, ByteEncodable, CommonTypeError};
use rand::{rngs::OsRng, RngCore};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// 32-byte Bandersnatch secret key type.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct BandersnatchSecretKey(pub ByteArray<32>);
impl_byte_encodable!(BandersnatchSecretKey);

impl SecretKey for BandersnatchSecretKey {
    type PublicKey = BandersnatchPubKey;

    // TODO: Crypto: generic rng
    fn generate() -> Self {
        let mut rng = OsRng;
        let mut buf = [0u8; 32];
        rng.fill_bytes(&mut buf);
        let sk = Self(ByteArray(buf));
        buf.zeroize();
        sk
    }

    fn from_seed(seed: &[u8; 32]) -> Result<Self, CryptoError> {
        let ark_secret = ArkSecret::from_seed(*seed);
        let mut buf = Vec::with_capacity(32);
        ark_secret.serialize_compressed(&mut buf)?;
        let sk = Self::from_slice(&buf)?;
        buf.zeroize();
        Ok(sk)
    }

    fn public_key(&self) -> Result<Self::PublicKey, CryptoError> {
        let ark_public = ArkSecret::deserialize_compressed_exact(self.as_slice())?.public_key();
        let mut buf = Vec::with_capacity(32);
        ark_public.serialize_compressed(&mut buf)?;
        let key = Self::PublicKey::from_slice(&buf)?;
        Ok(key)
    }
}

/// 32-byte Ed25519 secret key type.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Ed25519SecretKey(pub ByteArray<32>);
impl_byte_encodable!(Ed25519SecretKey);

impl SecretKey for Ed25519SecretKey {
    type PublicKey = Ed25519PubKey;

    // TODO: Crypto: generic rng
    fn generate() -> Self {
        let mut rng = OsRng;
        let mut buf = [0u8; 32];
        rng.fill_bytes(&mut buf);
        let sk = Self(ByteArray(buf));
        buf.zeroize();
        sk
    }

    fn from_seed(seed: &[u8; 32]) -> Result<Self, CryptoError> {
        Ok(Self(ByteArray(*seed)))
    }

    fn public_key(&self) -> Result<Self::PublicKey, CryptoError> {
        let signing_key = ed25519_consensus::SigningKey::try_from(self.as_slice())?;
        Ok(Ed25519PubKey::from_slice(
            signing_key.verification_key().as_bytes(),
        )?)
    }
}

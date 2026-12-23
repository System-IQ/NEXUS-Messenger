//! Prekey bundle: signed bundle of (Olm identity key + one-time key).
//! A PrekeyBundle is what one peer needs to start an Olm session with another.

use ed25519_dalek::{Signature, VerifyingKey};
use vodozemac::Curve25519PublicKey;
use crate::Identity;

pub const IDENTITY_KEY_LEN: usize = 32;
pub const ONE_TIME_KEY_LEN: usize = 32;
pub const SIGNATURE_LEN: usize = 64;

#[derive(Debug, PartialEq, Eq)]
pub enum PrekeyError {
    InvalidSignature,
    InvalidSenderKey,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrekeyBundle {
    identity_key: [u8; IDENTITY_KEY_LEN],
    one_time_key: [u8; ONE_TIME_KEY_LEN],
    signature: [u8; SIGNATURE_LEN],
}

impl PrekeyBundle {
    /// Create a bundle from an Identity and one of its one-time keys.
    /// Signed by the identity's Ed25519 signing key.
    pub fn create(identity: &Identity, one_time_key: Curve25519PublicKey) -> Self {
        let identity_key = identity.curve25519_key().to_bytes();
        let otk_bytes = one_time_key.to_bytes();
        let msg = Self::signing_payload(&identity_key, &otk_bytes);
        let signature = identity.sign(&msg);
        Self { identity_key, one_time_key: otk_bytes, signature }
    }

    /// Verify the bundle against the sender's Ed25519 public key.
    pub fn verify(&self, sender_ed25519: &[u8; 32]) -> Result<(), PrekeyError> {
        let vk = VerifyingKey::from_bytes(sender_ed25519)
            .map_err(|_| PrekeyError::InvalidSenderKey)?;
        let sig = Signature::from_bytes(&self.signature);
        let msg = Self::signing_payload(&self.identity_key, &self.one_time_key);
        vk.verify_strict(&msg, &sig)
            .map_err(|_| PrekeyError::InvalidSignature)
    }

    pub fn identity_key(&self) -> &[u8; IDENTITY_KEY_LEN] { &self.identity_key }
    pub fn one_time_key(&self) -> &[u8; ONE_TIME_KEY_LEN] { &self.one_time_key }
    pub fn signature(&self) -> &[u8; SIGNATURE_LEN] { &self.signature }

    fn signing_payload(identity_key: &[u8; 32], otk: &[u8; 32]) -> [u8; 64] {
        let mut buf = [0u8; 64];
        buf[..32].copy_from_slice(identity_key);
        buf[32..].copy_from_slice(otk);
        buf
    }
}

impl PrekeyBundle {
    pub fn from_parts(identity_key: [u8; 32], one_time_key: [u8; 32], signature: [u8; 64]) -> Self {
        Self { identity_key, one_time_key, signature }
    }
}

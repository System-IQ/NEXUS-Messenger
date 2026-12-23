pub mod contacts;
pub mod ffi;
pub mod delivery;
pub mod prekeys;
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::olm::OlmAccount;
use vodozemac::Curve25519PublicKey;

const MAGIC: &[u8; 8] = b"NEXUSID1";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const SECRET_LEN: usize = 32;
const TAG_LEN: usize = 16;
const HEADER_LEN: usize = 8 + SALT_LEN + NONCE_LEN;
const FILE_LEN: usize = HEADER_LEN + SECRET_LEN + TAG_LEN;
const PICKLE_KEY_LEN: usize = 32;
const MIN_PAYLOAD_LEN: usize = SECRET_LEN + PICKLE_KEY_LEN + 4;
const MAX_PICKLE_LEN: usize = 131_072;
const MIN_FILE_LEN: usize = HEADER_LEN + MIN_PAYLOAD_LEN + TAG_LEN;
const MAX_FILE_LEN: usize = HEADER_LEN + SECRET_LEN + PICKLE_KEY_LEN + 4 + MAX_PICKLE_LEN + TAG_LEN;

#[derive(Debug, PartialEq, Eq)]
pub enum StorageError {
    WeakPassword,
    InvalidFormat,
    RandomGenerationFailed,
    EncryptionFailed,
    AuthenticationFailed,
    KeyDerivationFailed,
    IoError,
}

pub struct Identity {
    signing_key: SigningKey,
    olm_account: OlmAccount,
    pickle_key: Zeroizing<[u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicIdentity {
    public_key: [u8; 32],
    fingerprint: [u8; 32],
}

impl Identity {
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        let olm_account = OlmAccount::new();
        let mut pickle_key = Zeroizing::new([0u8; 32]);
        OsRng.try_fill_bytes(&mut *pickle_key).expect("OS RNG must work");
        Self { signing_key, olm_account, pickle_key }
    }

    pub fn public_identity(&self) -> PublicIdentity {
        let public_key = self.signing_key.verifying_key().to_bytes();

        PublicIdentity::from_bytes(public_key).expect("Generated public key must be valid")
    }

    pub fn olm_account(&self) -> &OlmAccount { &self.olm_account }
    pub fn olm_account_mut(&mut self) -> &mut OlmAccount { &mut self.olm_account }
    pub fn curve25519_key(&self) -> Curve25519PublicKey { self.olm_account.curve25519_key() }

    pub fn iroh_secret_key(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"NEXUS-IROH-ENDPOINT-V1");
        h.update(self.signing_key.to_bytes());
        let d = h.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&d);
        out
    }

    pub fn pickle_session(&self, session: &crate::crypto::olm::OlmSession) -> String {
        session.to_pickle_string(&self.pickle_key)
    }

    pub fn unpickle_session(&self, s: &str) -> Result<crate::crypto::olm::OlmSession, StorageError> {
        crate::crypto::olm::OlmSession::from_pickle_string(s, &self.pickle_key)
            .map_err(|_| StorageError::InvalidFormat)
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing_key.sign(message).to_bytes()
    }

    fn derive_key(password: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>, StorageError> {
        let params = Params::new(19 * 1024, 2, 1, Some(32))
            .map_err(|_| StorageError::KeyDerivationFailed)?;

        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

        let mut key = Zeroizing::new([0u8; 32]);

        argon2
            .hash_password_into(password.as_bytes(), salt, &mut *key)
            .map_err(|_| StorageError::KeyDerivationFailed)?;

        Ok(key)
    }

    /// Export the private identity in encrypted form.
    pub fn export_encrypted(&self, password: &str) -> Result<Vec<u8>, StorageError> {
        if password.len() < 12 { return Err(StorageError::WeakPassword); }
        let mut salt = [0u8; SALT_LEN];
        let mut nonce = [0u8; NONCE_LEN];
        let mut rng = OsRng;
        rng.try_fill_bytes(&mut salt).map_err(|_| StorageError::RandomGenerationFailed)?;
        rng.try_fill_bytes(&mut nonce).map_err(|_| StorageError::RandomGenerationFailed)?;
        let key = Self::derive_key(password, &salt)?;
        let cipher = XChaCha20Poly1305::new_from_slice(&key[..]).map_err(|_| StorageError::EncryptionFailed)?;
        let olm_pickle_str = self.olm_account.to_pickle_string(&self.pickle_key);
        let olm_pickle_bytes = olm_pickle_str.as_bytes();
        if olm_pickle_bytes.len() > MAX_PICKLE_LEN { return Err(StorageError::InvalidFormat); }
        let mut payload = Zeroizing::new(Vec::with_capacity(MIN_PAYLOAD_LEN + olm_pickle_bytes.len()));
        payload.extend_from_slice(&self.signing_key.to_bytes());
        payload.extend_from_slice(&*self.pickle_key);
        payload.extend_from_slice(&(olm_pickle_bytes.len() as u32).to_le_bytes());
        payload.extend_from_slice(olm_pickle_bytes);
        let mut header = Vec::with_capacity(HEADER_LEN);
        header.extend_from_slice(MAGIC);
        header.extend_from_slice(&salt);
        header.extend_from_slice(&nonce);
        let ciphertext = cipher.encrypt(XNonce::from_slice(&nonce), Payload { msg: &payload[..], aad: &header })
            .map_err(|_| StorageError::EncryptionFailed)?;
        let mut output = header;
        output.extend_from_slice(&ciphertext);
        Ok(output)
    }

    /// Restore an identity from its encrypted representation.
    pub fn import_encrypted(data: &[u8], password: &str) -> Result<Self, StorageError> {
        if data.len() < MIN_FILE_LEN || data.len() > MAX_FILE_LEN { return Err(StorageError::InvalidFormat); }
        if &data[..8] != MAGIC { return Err(StorageError::InvalidFormat); }
        let salt = &data[8..8 + SALT_LEN];
        let nonce_start = 8 + SALT_LEN;
        let nonce_end = nonce_start + NONCE_LEN;
        let nonce = &data[nonce_start..nonce_end];
        let header = &data[..HEADER_LEN];
        let ciphertext = &data[HEADER_LEN..];
        let key = Self::derive_key(password, salt)?;
        let cipher = XChaCha20Poly1305::new_from_slice(&key[..]).map_err(|_| StorageError::AuthenticationFailed)?;
        let payload = Zeroizing::new(cipher.decrypt(XNonce::from_slice(nonce), Payload { msg: ciphertext, aad: header })
            .map_err(|_| StorageError::AuthenticationFailed)?);
        if payload.len() < MIN_PAYLOAD_LEN { return Err(StorageError::InvalidFormat); }
        let mut signing_bytes = Zeroizing::new([0u8; 32]);
        signing_bytes.copy_from_slice(&payload[0..32]);
        let signing_key = SigningKey::from_bytes(&signing_bytes);
        let mut pickle_key = Zeroizing::new([0u8; 32]);
        pickle_key.copy_from_slice(&payload[32..64]);
        let mut len_bytes = [0u8; 4];
        len_bytes.copy_from_slice(&payload[64..68]);
        let pickle_len = u32::from_le_bytes(len_bytes) as usize;
        if pickle_len == 0 || pickle_len > MAX_PICKLE_LEN { return Err(StorageError::InvalidFormat); }
        if payload.len() != MIN_PAYLOAD_LEN + pickle_len { return Err(StorageError::InvalidFormat); }
        let pickle_slice = &payload[MIN_PAYLOAD_LEN..];
        let pickle_str = std::str::from_utf8(pickle_slice).map_err(|_| StorageError::InvalidFormat)?;
        let olm_account = OlmAccount::from_pickle_string(pickle_str, &pickle_key)
            .map_err(|_| StorageError::InvalidFormat)?;
        Ok(Self { signing_key, olm_account, pickle_key })
    }
}

impl PublicIdentity {
    pub fn from_bytes(bytes: [u8; 32]) -> Option<Self> {
        VerifyingKey::from_bytes(&bytes).ok()?;

        let digest = Sha256::digest(bytes);

        let mut fingerprint = [0u8; 32];
        fingerprint.copy_from_slice(&digest);

        Some(Self {
            public_key: bytes,
            fingerprint,
        })
    }

    pub fn public_key(&self) -> &[u8; 32] {
        &self.public_key
    }

    pub fn fingerprint(&self) -> &[u8; 32] {
        &self.fingerprint
    }

    pub fn fingerprint_hex(&self) -> String {
        self.fingerprint
            .iter()
            .map(|byte| format!("{:02x}", byte))
            .collect()
    }

    pub fn verify(&self, message: &[u8], signature_bytes: &[u8; 64]) -> bool {
        let Ok(public_key) = VerifyingKey::from_bytes(&self.public_key) else {
            return false;
        };

        let signature = Signature::from_bytes(signature_bytes);

        public_key.verify_strict(message, &signature).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identities_have_distinct_keys() {
        let first = Identity::generate();
        let second = Identity::generate();

        assert_ne!(first.public_identity(), second.public_identity());
    }

    #[test]
    fn valid_signature_is_verified() {
        let identity = Identity::generate();
        let public = identity.public_identity();

        let message = b"NEXUS identity verification";
        let signature = identity.sign(message);

        assert!(public.verify(message, &signature));
    }

    #[test]
    fn modified_message_is_rejected() {
        let identity = Identity::generate();
        let public = identity.public_identity();

        let signature = identity.sign(b"Original message");

        assert!(!public.verify(b"Modified message", &signature));
    }

    #[test]
    fn public_identity_round_trip() {
        let identity = Identity::generate();
        let public = identity.public_identity();

        let restored =
            PublicIdentity::from_bytes(*public.public_key()).expect("Public key must be valid");

        assert_eq!(public, restored);
    }

    #[test]
    fn encrypted_identity_round_trip() {
        let identity = Identity::generate();
        let original = identity.public_identity();

        let encrypted = identity
            .export_encrypted("NexusStrongPassword2026")
            .unwrap();

        let restored = Identity::import_encrypted(&encrypted, "NexusStrongPassword2026").unwrap();

        assert_eq!(original, restored.public_identity());
    }

    #[test]
    fn wrong_password_is_rejected() {
        let identity = Identity::generate();

        let encrypted = identity
            .export_encrypted("NexusStrongPassword2026")
            .unwrap();

        let result = Identity::import_encrypted(&encrypted, "IncorrectPassword2026");

        assert_eq!(
            result.err().expect("Expected an error"),
            StorageError::AuthenticationFailed
        );
    }

    #[test]
    fn corrupted_data_is_rejected() {
        let identity = Identity::generate();

        let mut encrypted = identity
            .export_encrypted("NexusStrongPassword2026")
            .unwrap();

        encrypted[50] ^= 0x01;

        let result = Identity::import_encrypted(&encrypted, "NexusStrongPassword2026");

        assert_eq!(
            result.err().expect("Expected an error"),
            StorageError::AuthenticationFailed
        );
    }

    #[test]
    fn weak_password_is_rejected() {
        let identity = Identity::generate();

        let result = identity.export_encrypted("123");

        assert_eq!(
            result.expect_err("Expected an error"),
            StorageError::WeakPassword
        );
    }
}

pub mod storage;

pub mod database;

pub mod crypto;

pub mod transport;

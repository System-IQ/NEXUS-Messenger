use hkdf::Hkdf;
use rand::rngs::OsRng;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

const KEY_LEN: usize = 32;
const MATERIAL_LEN: usize = 64;
const MAX_CONTEXT_LEN: usize = 1024;
const PROTOCOL_LABEL: &[u8] = b"NEXUS-MESSAGE-SESSION-V1";

#[derive(Debug, PartialEq, Eq)]
pub enum KeyExchangeError {
    InvalidContext,
    InvalidPeerKey,
    KeyDerivationFailed,
}

pub struct KeyExchangeKeyPair {
    secret: StaticSecret,
    public: PublicKey,
}

impl KeyExchangeKeyPair {
    pub fn generate() -> Self {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }

    pub fn public_key(&self) -> [u8; KEY_LEN] {
        self.public.to_bytes()
    }

    /// Derive 64 bytes of context-bound key material.
    /// Both peers must use the same salt and context.
    pub fn derive_session_material(
        self,
        peer_public_key: [u8; KEY_LEN],
        salt: &[u8; KEY_LEN],
        context: &[u8],
    ) -> Result<Zeroizing<[u8; MATERIAL_LEN]>, KeyExchangeError> {
        if context.is_empty() || context.len() > MAX_CONTEXT_LEN {
            return Err(KeyExchangeError::InvalidContext);
        }

        let peer_public = PublicKey::from(peer_public_key);
        let shared = self.secret.diffie_hellman(&peer_public);

        if shared.as_bytes().iter().all(|byte| *byte == 0) {
            return Err(KeyExchangeError::InvalidPeerKey);
        }

        let hkdf = Hkdf::<Sha256>::new(Some(salt), shared.as_bytes());

        let mut info = Vec::with_capacity(PROTOCOL_LABEL.len() + context.len());
        info.extend_from_slice(PROTOCOL_LABEL);
        info.extend_from_slice(context);

        let mut material = Zeroizing::new([0u8; MATERIAL_LEN]);

        hkdf.expand(&info, &mut *material)
            .map_err(|_| KeyExchangeError::KeyDerivationFailed)?;

        Ok(material)
    }

    /// Compatibility helper for callers that need one 32-byte key.
    pub fn derive_session_key(
        self,
        peer_public_key: [u8; KEY_LEN],
        salt: &[u8; KEY_LEN],
        context: &[u8],
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, KeyExchangeError> {
        let material = self.derive_session_material(peer_public_key, salt, context)?;

        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        key.copy_from_slice(&material[..KEY_LEN]);

        Ok(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_salt() -> [u8; KEY_LEN] {
        [42u8; KEY_LEN]
    }

    #[test]
    fn both_peers_derive_identical_session_keys() {
        let alice = KeyExchangeKeyPair::generate();
        let bob = KeyExchangeKeyPair::generate();

        let alice_public = alice.public_key();
        let bob_public = bob.public_key();

        let alice_key = alice
            .derive_session_key(bob_public, &test_salt(), b"conversation-001")
            .unwrap();

        let bob_key = bob
            .derive_session_key(alice_public, &test_salt(), b"conversation-001")
            .unwrap();

        assert_eq!(&*alice_key, &*bob_key);
    }

    #[test]
    fn both_peers_derive_identical_session_material() {
        let alice = KeyExchangeKeyPair::generate();
        let bob = KeyExchangeKeyPair::generate();

        let alice_public = alice.public_key();
        let bob_public = bob.public_key();

        let alice_material = alice
            .derive_session_material(bob_public, &test_salt(), b"conversation-001")
            .unwrap();

        let bob_material = bob
            .derive_session_material(alice_public, &test_salt(), b"conversation-001")
            .unwrap();

        assert_eq!(&*alice_material, &*bob_material);
    }

    #[test]
    fn different_contexts_produce_different_keys() {
        let alice = KeyExchangeKeyPair::generate();
        let bob = KeyExchangeKeyPair::generate();

        let alice_public = alice.public_key();
        let bob_public = bob.public_key();

        let first = alice
            .derive_session_key(bob_public, &test_salt(), b"conversation-001")
            .unwrap();

        let second = bob
            .derive_session_key(alice_public, &test_salt(), b"conversation-002")
            .unwrap();

        assert_ne!(&*first, &*second);
    }

    #[test]
    fn different_salts_produce_different_keys() {
        let alice = KeyExchangeKeyPair::generate();
        let bob = KeyExchangeKeyPair::generate();

        let alice_public = alice.public_key();
        let bob_public = bob.public_key();

        let first = alice
            .derive_session_key(bob_public, &[1u8; KEY_LEN], b"conversation-001")
            .unwrap();

        let second = bob
            .derive_session_key(alice_public, &[2u8; KEY_LEN], b"conversation-001")
            .unwrap();

        assert_ne!(&*first, &*second);
    }

    #[test]
    fn all_zero_peer_key_is_rejected() {
        let alice = KeyExchangeKeyPair::generate();

        let result = alice.derive_session_key([0u8; KEY_LEN], &test_salt(), b"conversation-001");

        assert_eq!(result.unwrap_err(), KeyExchangeError::InvalidPeerKey);
    }

    #[test]
    fn empty_context_is_rejected() {
        let alice = KeyExchangeKeyPair::generate();
        let bob = KeyExchangeKeyPair::generate();

        let result = alice.derive_session_key(bob.public_key(), &test_salt(), b"");

        assert_eq!(result.unwrap_err(), KeyExchangeError::InvalidContext);
    }

    #[test]
    fn oversized_context_is_rejected() {
        let alice = KeyExchangeKeyPair::generate();
        let bob = KeyExchangeKeyPair::generate();
        let context = vec![1u8; MAX_CONTEXT_LEN + 1];

        let result = alice.derive_session_key(bob.public_key(), &test_salt(), &context);

        assert_eq!(result.unwrap_err(), KeyExchangeError::InvalidContext);
    }
}

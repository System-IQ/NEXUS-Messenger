//! Wrapper around vodozemac's Olm (X3DH + Double Ratchet).
//!
//! This module is the ONLY place in NEXUS that touches vodozemac directly.
//! All other code must use these types.

use vodozemac::olm::{Account, InboundCreationResult, OlmMessage, PreKeyMessage, Session, SessionConfig};
use vodozemac::Curve25519PublicKey;

/// An Olm account: identity keys + one-time keys.
pub struct OlmAccount {
    inner: Account,
}

/// An Olm session: forward-secret bidirectional messaging with one peer.
pub struct OlmSession {
    inner: Session,
}

impl Default for OlmAccount {
    fn default() -> Self {
        Self::new()
    }
}

impl OlmAccount {
    pub fn new() -> Self {
        Self {
            inner: Account::new(),
        }
    }

    pub fn curve25519_key(&self) -> Curve25519PublicKey {
        self.inner.curve25519_key()
    }

    pub fn generate_one_time_keys(&mut self, count: usize) {
        self.inner.generate_one_time_keys(count);
    }

    pub fn first_one_time_key(&self) -> Option<Curve25519PublicKey> {
        self.inner.one_time_keys().values().next().copied()
    }

    pub fn mark_keys_as_published(&mut self) {
        self.inner.mark_keys_as_published();
    }

    pub fn create_outbound_session(
        &self,
        their_identity_key: Curve25519PublicKey,
        their_one_time_key: Curve25519PublicKey,
    ) -> Result<OlmSession, Box<dyn std::error::Error>> {
        let session = self.inner.create_outbound_session(
            SessionConfig::version_1(),
            their_identity_key,
            their_one_time_key,
        )?;
        Ok(OlmSession { inner: session })
    }

    /// Bob creates an inbound session from Alice's PreKey message.
    /// Returns (session, decrypted_first_message).
    pub fn create_inbound_session(
        &mut self,
        their_identity_key: Curve25519PublicKey,
        prekey_message: &PreKeyMessage,
    ) -> Result<(OlmSession, Vec<u8>), Box<dyn std::error::Error>> {
        let result: InboundCreationResult = self.inner.create_inbound_session(
            SessionConfig::version_1(),
            their_identity_key,
            prekey_message,
        )?;
        Ok((OlmSession { inner: result.session }, result.plaintext))
    }
}

impl OlmSession {
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<OlmMessage, Box<dyn std::error::Error>> {
        self.inner
            .encrypt(plaintext)
            .map_err(|e| Box::new(e) as Box<dyn std::error::Error>)
    }

    pub fn decrypt(&mut self, message: &OlmMessage) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        self.inner
            .decrypt(message)
            .map_err(|e| Box::new(e) as Box<dyn std::error::Error>)
    }
}

impl OlmAccount {
    pub fn to_pickle_string(&self, pickle_key: &[u8; 32]) -> String {
        self.inner.pickle().encrypt(pickle_key)
    }
    pub fn from_pickle_string(
        pickle_str: &str,
        pickle_key: &[u8; 32],
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let pickle = vodozemac::olm::AccountPickle::from_encrypted(pickle_str, pickle_key)?;
        let account: Account = pickle.into();
        Ok(Self { inner: account })
    }
}

impl OlmAccount {
    /// Return all unconsumed one-time keys.
    pub fn one_time_keys(&self) -> Vec<Curve25519PublicKey> {
        self.inner.one_time_keys().values().copied().collect()
    }
}

impl OlmSession {
    pub fn to_pickle_string(&self, pickle_key: &[u8; 32]) -> String {
        self.inner.pickle().encrypt(pickle_key)
    }
    pub fn from_pickle_string(
        s: &str,
        k: &[u8; 32],
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let p = vodozemac::olm::SessionPickle::from_encrypted(s, k)?;
        Ok(Self { inner: Session::from_pickle(p) })
    }
}

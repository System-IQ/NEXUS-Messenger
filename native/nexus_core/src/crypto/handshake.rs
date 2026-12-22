use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{Identity, PublicIdentity};

use super::key_exchange::{KeyExchangeError, KeyExchangeKeyPair};
use super::message::MessageCipher;

const KEY_LEN: usize = 32;
const SIGNATURE_LEN: usize = 64;
const PROTOCOL_LABEL: &[u8] = b"NEXUS-AUTHENTICATED-HANDSHAKE-V1";
const SESSION_CONTEXT: &[u8] = b"NEXUS-AUTHENTICATED-SESSION-V1";

#[derive(Debug, PartialEq, Eq)]
pub enum HandshakeError {
    IdentityMismatch,
    DuplicateIdentity,
    InvalidPeerSignature,
    InvalidLocalEphemeralKey,
    InvalidPeerIdentity,
    KeyExchange(KeyExchangeError),
}

/// Independent directional keys derived from an authenticated handshake.
pub struct DirectionalSessionKeys {
    send_key: Zeroizing<[u8; KEY_LEN]>,
    receive_key: Zeroizing<[u8; KEY_LEN]>,
}

impl std::fmt::Debug for DirectionalSessionKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectionalSessionKeys")
            .field("send_key", &"[REDACTED]")
            .field("receive_key", &"[REDACTED]")
            .finish()
    }
}

impl DirectionalSessionKeys {
    pub fn send_key(&self) -> &[u8; KEY_LEN] {
        &self.send_key
    }

    pub fn receive_key(&self) -> &[u8; KEY_LEN] {
        &self.receive_key
    }

    /// Consume the session keys and create direction-specific message ciphers.
    /// The returned tuple is (sender, receiver).
    pub fn into_message_ciphers(self) -> (MessageCipher, MessageCipher) {
        (
            MessageCipher::new(self.send_key),
            MessageCipher::new(self.receive_key),
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandshakeHello {
    identity_public_key: [u8; KEY_LEN],
    ephemeral_public_key: [u8; KEY_LEN],
    nonce: [u8; KEY_LEN],
}

impl HandshakeHello {
    pub fn create(identity: &Identity, ephemeral: &KeyExchangeKeyPair) -> Self {
        let mut nonce = [0u8; KEY_LEN];
        OsRng.fill_bytes(&mut nonce);

        Self {
            identity_public_key: *identity.public_identity().public_key(),
            ephemeral_public_key: ephemeral.public_key(),
            nonce,
        }
    }

    pub fn identity_public_key(&self) -> &[u8; KEY_LEN] {
        &self.identity_public_key
    }

    pub fn ephemeral_public_key(&self) -> &[u8; KEY_LEN] {
        &self.ephemeral_public_key
    }

    pub fn nonce(&self) -> &[u8; KEY_LEN] {
        &self.nonce
    }
}

#[derive(Debug)]
pub struct HandshakeProof {
    signature: [u8; SIGNATURE_LEN],
}

impl HandshakeProof {
    pub fn sign(
        identity: &Identity,
        local: &HandshakeHello,
        peer: &HandshakeHello,
    ) -> Result<Self, HandshakeError> {
        if identity.public_identity().public_key() != &local.identity_public_key {
            return Err(HandshakeError::IdentityMismatch);
        }

        let transcript = build_transcript(local, peer)?;

        Ok(Self {
            signature: identity.sign(&transcript),
        })
    }
}

fn build_transcript(
    first: &HandshakeHello,
    second: &HandshakeHello,
) -> Result<Vec<u8>, HandshakeError> {
    if first.identity_public_key == second.identity_public_key {
        return Err(HandshakeError::DuplicateIdentity);
    }

    let mut transcript = Vec::with_capacity(PROTOCOL_LABEL.len() + 2 * 96);
    transcript.extend_from_slice(PROTOCOL_LABEL);

    // Canonical ordering makes both peers sign identical transcript bytes.
    let (lower, upper) = if first.identity_public_key < second.identity_public_key {
        (first, second)
    } else {
        (second, first)
    };

    for hello in [lower, upper] {
        transcript.extend_from_slice(&hello.identity_public_key);
        transcript.extend_from_slice(&hello.ephemeral_public_key);
        transcript.extend_from_slice(&hello.nonce);
    }

    Ok(transcript)
}

pub fn complete_handshake(
    local_identity: &Identity,
    local_ephemeral: KeyExchangeKeyPair,
    local_hello: &HandshakeHello,
    peer_hello: &HandshakeHello,
    peer_proof: &HandshakeProof,
    expected_peer: &PublicIdentity,
) -> Result<DirectionalSessionKeys, HandshakeError> {
    if local_identity.public_identity().public_key() != &local_hello.identity_public_key {
        return Err(HandshakeError::IdentityMismatch);
    }

    if local_ephemeral.public_key() != local_hello.ephemeral_public_key {
        return Err(HandshakeError::InvalidLocalEphemeralKey);
    }

    if expected_peer.public_key() != &peer_hello.identity_public_key {
        return Err(HandshakeError::InvalidPeerIdentity);
    }

    let transcript = build_transcript(local_hello, peer_hello)?;

    if !expected_peer.verify(&transcript, &peer_proof.signature) {
        return Err(HandshakeError::InvalidPeerSignature);
    }

    let transcript_hash: [u8; KEY_LEN] = Sha256::digest(&transcript).into();

    let material = local_ephemeral
        .derive_session_material(
            peer_hello.ephemeral_public_key,
            &transcript_hash,
            SESSION_CONTEXT,
        )
        .map_err(HandshakeError::KeyExchange)?;

    let mut first_direction = Zeroizing::new([0u8; KEY_LEN]);
    let mut second_direction = Zeroizing::new([0u8; KEY_LEN]);

    first_direction.copy_from_slice(&material[..KEY_LEN]);
    second_direction.copy_from_slice(&material[KEY_LEN..]);

    // The lower public identity sends with the first key.
    // The higher public identity receives with that same key.
    let (send_key, receive_key) =
        if local_hello.identity_public_key < peer_hello.identity_public_key {
            (first_direction, second_direction)
        } else {
            (second_direction, first_direction)
        };

    Ok(DirectionalSessionKeys {
        send_key,
        receive_key,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_peers_complete_authenticated_handshake() {
        let alice_identity = Identity::generate();
        let bob_identity = Identity::generate();

        let alice_ephemeral = KeyExchangeKeyPair::generate();
        let bob_ephemeral = KeyExchangeKeyPair::generate();

        let alice_hello = HandshakeHello::create(&alice_identity, &alice_ephemeral);
        let bob_hello = HandshakeHello::create(&bob_identity, &bob_ephemeral);

        let alice_proof = HandshakeProof::sign(&alice_identity, &alice_hello, &bob_hello).unwrap();
        let bob_proof = HandshakeProof::sign(&bob_identity, &bob_hello, &alice_hello).unwrap();

        let alice_key = complete_handshake(
            &alice_identity,
            alice_ephemeral,
            &alice_hello,
            &bob_hello,
            &bob_proof,
            &bob_identity.public_identity(),
        )
        .unwrap();

        let bob_key = complete_handshake(
            &bob_identity,
            bob_ephemeral,
            &bob_hello,
            &alice_hello,
            &alice_proof,
            &alice_identity.public_identity(),
        )
        .unwrap();

        assert_eq!(alice_key.send_key(), bob_key.receive_key());
        assert_eq!(alice_key.receive_key(), bob_key.send_key());

        assert_ne!(alice_key.send_key(), alice_key.receive_key());
        assert_ne!(bob_key.send_key(), bob_key.receive_key());

        let (alice_sender, alice_receiver) = alice_key.into_message_ciphers();
        let (bob_sender, bob_receiver) = bob_key.into_message_ciphers();

        let alice_message = alice_sender
            .encrypt("conversation-001", "alice", "message-001", b"Hello Bob")
            .unwrap();

        let received_by_bob = bob_receiver
            .decrypt("conversation-001", "alice", "message-001", &alice_message)
            .unwrap();

        assert_eq!(received_by_bob, b"Hello Bob");

        let bob_message = bob_sender
            .encrypt("conversation-001", "bob", "message-002", b"Hello Alice")
            .unwrap();

        let received_by_alice = alice_receiver
            .decrypt("conversation-001", "bob", "message-002", &bob_message)
            .unwrap();

        assert_eq!(received_by_alice, b"Hello Alice");
    }

    #[test]
    fn modified_peer_nonce_invalidates_signature() {
        let alice = Identity::generate();
        let bob = Identity::generate();

        let alice_ephemeral = KeyExchangeKeyPair::generate();
        let bob_ephemeral = KeyExchangeKeyPair::generate();

        let alice_hello = HandshakeHello::create(&alice, &alice_ephemeral);
        let mut bob_hello = HandshakeHello::create(&bob, &bob_ephemeral);

        let bob_proof = HandshakeProof::sign(&bob, &bob_hello, &alice_hello).unwrap();

        bob_hello.nonce[0] ^= 1;

        let result = complete_handshake(
            &alice,
            alice_ephemeral,
            &alice_hello,
            &bob_hello,
            &bob_proof,
            &bob.public_identity(),
        );

        assert_eq!(result.unwrap_err(), HandshakeError::InvalidPeerSignature);
    }

    #[test]
    fn unexpected_peer_identity_is_rejected() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let mallory = Identity::generate();

        let alice_ephemeral = KeyExchangeKeyPair::generate();
        let bob_ephemeral = KeyExchangeKeyPair::generate();

        let alice_hello = HandshakeHello::create(&alice, &alice_ephemeral);
        let bob_hello = HandshakeHello::create(&bob, &bob_ephemeral);

        let bob_proof = HandshakeProof::sign(&bob, &bob_hello, &alice_hello).unwrap();

        let result = complete_handshake(
            &alice,
            alice_ephemeral,
            &alice_hello,
            &bob_hello,
            &bob_proof,
            &mallory.public_identity(),
        );

        assert_eq!(result.unwrap_err(), HandshakeError::InvalidPeerIdentity);
    }

    #[test]
    fn forged_signature_is_rejected() {
        let alice = Identity::generate();
        let bob = Identity::generate();

        let alice_ephemeral = KeyExchangeKeyPair::generate();
        let bob_ephemeral = KeyExchangeKeyPair::generate();

        let alice_hello = HandshakeHello::create(&alice, &alice_ephemeral);
        let bob_hello = HandshakeHello::create(&bob, &bob_ephemeral);

        let mut bob_proof = HandshakeProof::sign(&bob, &bob_hello, &alice_hello).unwrap();

        bob_proof.signature[0] ^= 1;

        let result = complete_handshake(
            &alice,
            alice_ephemeral,
            &alice_hello,
            &bob_hello,
            &bob_proof,
            &bob.public_identity(),
        );

        assert_eq!(result.unwrap_err(), HandshakeError::InvalidPeerSignature);
    }

    #[test]
    fn proof_cannot_be_created_for_another_identity() {
        let alice = Identity::generate();
        let bob = Identity::generate();

        let alice_ephemeral = KeyExchangeKeyPair::generate();
        let bob_ephemeral = KeyExchangeKeyPair::generate();

        let alice_hello = HandshakeHello::create(&alice, &alice_ephemeral);
        let bob_hello = HandshakeHello::create(&bob, &bob_ephemeral);

        let result = HandshakeProof::sign(&bob, &alice_hello, &bob_hello);

        assert_eq!(result.unwrap_err(), HandshakeError::IdentityMismatch);
    }

    #[test]
    fn same_identity_cannot_handshake_with_itself() {
        let identity = Identity::generate();
        let first_ephemeral = KeyExchangeKeyPair::generate();
        let second_ephemeral = KeyExchangeKeyPair::generate();

        let first = HandshakeHello::create(&identity, &first_ephemeral);
        let second = HandshakeHello::create(&identity, &second_ephemeral);

        let result = HandshakeProof::sign(&identity, &first, &second);

        assert_eq!(result.unwrap_err(), HandshakeError::DuplicateIdentity);
    }

    #[test]
    fn mismatched_local_ephemeral_key_is_rejected() {
        let alice = Identity::generate();
        let bob = Identity::generate();

        let alice_ephemeral = KeyExchangeKeyPair::generate();
        let wrong_ephemeral = KeyExchangeKeyPair::generate();
        let bob_ephemeral = KeyExchangeKeyPair::generate();

        let alice_hello = HandshakeHello::create(&alice, &alice_ephemeral);
        let bob_hello = HandshakeHello::create(&bob, &bob_ephemeral);

        let bob_proof = HandshakeProof::sign(&bob, &bob_hello, &alice_hello).unwrap();

        let result = complete_handshake(
            &alice,
            wrong_ephemeral,
            &alice_hello,
            &bob_hello,
            &bob_proof,
            &bob.public_identity(),
        );

        assert_eq!(
            result.unwrap_err(),
            HandshakeError::InvalidLocalEphemeralKey
        );
    }
}

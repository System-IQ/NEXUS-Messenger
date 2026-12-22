use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use zeroize::Zeroizing;

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const MAX_METADATA_FIELD: usize = 256;
const MAX_PLAINTEXT_LEN: usize = 1024 * 1024;
const AAD_LABEL: &[u8] = b"NEXUS-ENCRYPTED-MESSAGE-V1";

#[derive(Debug, PartialEq, Eq)]
pub enum MessageCipherError {
    InvalidMetadata,
    MessageTooLarge,
    InvalidCiphertextLength,
    InvalidKey,
    EncryptionFailed,
    AuthenticationFailed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedMessage {
    nonce: [u8; NONCE_LEN],
    ciphertext: Vec<u8>,
}

impl EncryptedMessage {
    pub fn from_parts(
        nonce: [u8; NONCE_LEN],
        ciphertext: Vec<u8>,
    ) -> Result<Self, MessageCipherError> {
        if ciphertext.len() < TAG_LEN || ciphertext.len() > MAX_PLAINTEXT_LEN + TAG_LEN {
            return Err(MessageCipherError::InvalidCiphertextLength);
        }

        Ok(Self { nonce, ciphertext })
    }

    pub fn nonce(&self) -> &[u8; NONCE_LEN] {
        &self.nonce
    }

    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }
}

pub struct MessageCipher {
    session_key: Zeroizing<[u8; KEY_LEN]>,
}

impl MessageCipher {
    /// Takes exclusive ownership of the derived session key.
    pub fn new(session_key: Zeroizing<[u8; KEY_LEN]>) -> Self {
        Self { session_key }
    }

    pub fn encrypt(
        &self,
        conversation_id: &str,
        sender_id: &str,
        message_id: &str,
        plaintext: &[u8],
    ) -> Result<EncryptedMessage, MessageCipherError> {
        if plaintext.len() > MAX_PLAINTEXT_LEN {
            return Err(MessageCipherError::MessageTooLarge);
        }

        let aad = build_aad(conversation_id, sender_id, message_id)?;

        let cipher = XChaCha20Poly1305::new_from_slice(&self.session_key[..])
            .map_err(|_| MessageCipherError::InvalidKey)?;

        let mut nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);

        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| MessageCipherError::EncryptionFailed)?;

        Ok(EncryptedMessage { nonce, ciphertext })
    }

    pub fn decrypt(
        &self,
        conversation_id: &str,
        sender_id: &str,
        message_id: &str,
        encrypted: &EncryptedMessage,
    ) -> Result<Vec<u8>, MessageCipherError> {
        if encrypted.ciphertext.len() < TAG_LEN
            || encrypted.ciphertext.len() > MAX_PLAINTEXT_LEN + TAG_LEN
        {
            return Err(MessageCipherError::InvalidCiphertextLength);
        }

        let aad = build_aad(conversation_id, sender_id, message_id)?;

        let cipher = XChaCha20Poly1305::new_from_slice(&self.session_key[..])
            .map_err(|_| MessageCipherError::InvalidKey)?;

        cipher
            .decrypt(
                XNonce::from_slice(&encrypted.nonce),
                Payload {
                    msg: &encrypted.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| MessageCipherError::AuthenticationFailed)
    }
}

fn build_aad(
    conversation_id: &str,
    sender_id: &str,
    message_id: &str,
) -> Result<Vec<u8>, MessageCipherError> {
    let fields = [conversation_id, sender_id, message_id];

    if fields
        .iter()
        .any(|field| field.is_empty() || field.len() > MAX_METADATA_FIELD)
    {
        return Err(MessageCipherError::InvalidMetadata);
    }

    let capacity = AAD_LABEL.len() + fields.iter().map(|field| 4 + field.len()).sum::<usize>();

    let mut aad = Vec::with_capacity(capacity);
    aad.extend_from_slice(AAD_LABEL);

    for field in fields {
        let bytes = field.as_bytes();
        let length = u32::try_from(bytes.len()).map_err(|_| MessageCipherError::InvalidMetadata)?;

        aad.extend_from_slice(&length.to_be_bytes());
        aad.extend_from_slice(bytes);
    }

    Ok(aad)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cipher_with_byte(byte: u8) -> MessageCipher {
        MessageCipher::new(Zeroizing::new([byte; KEY_LEN]))
    }

    fn encrypt_sample(cipher: &MessageCipher) -> EncryptedMessage {
        cipher
            .encrypt(
                "conversation-001",
                "alice",
                "message-001",
                b"Hello from NEXUS",
            )
            .unwrap()
    }

    #[test]
    fn encrypt_decrypt_round_trip() {
        let cipher = cipher_with_byte(7);
        let encrypted = encrypt_sample(&cipher);

        let plaintext = cipher
            .decrypt("conversation-001", "alice", "message-001", &encrypted)
            .unwrap();

        assert_eq!(plaintext, b"Hello from NEXUS");
    }

    #[test]
    fn wrong_key_is_rejected() {
        let sender = cipher_with_byte(7);
        let receiver = cipher_with_byte(8);
        let encrypted = encrypt_sample(&sender);

        let result = receiver.decrypt("conversation-001", "alice", "message-001", &encrypted);

        assert_eq!(
            result.unwrap_err(),
            MessageCipherError::AuthenticationFailed
        );
    }

    #[test]
    fn modified_ciphertext_is_rejected() {
        let cipher = cipher_with_byte(7);
        let mut encrypted = encrypt_sample(&cipher);
        encrypted.ciphertext[0] ^= 1;

        let result = cipher.decrypt("conversation-001", "alice", "message-001", &encrypted);

        assert_eq!(
            result.unwrap_err(),
            MessageCipherError::AuthenticationFailed
        );
    }

    #[test]
    fn modified_nonce_is_rejected() {
        let cipher = cipher_with_byte(7);
        let mut encrypted = encrypt_sample(&cipher);
        encrypted.nonce[0] ^= 1;

        let result = cipher.decrypt("conversation-001", "alice", "message-001", &encrypted);

        assert_eq!(
            result.unwrap_err(),
            MessageCipherError::AuthenticationFailed
        );
    }

    #[test]
    fn modified_conversation_id_is_rejected() {
        let cipher = cipher_with_byte(7);
        let encrypted = encrypt_sample(&cipher);

        let result = cipher.decrypt("conversation-002", "alice", "message-001", &encrypted);

        assert_eq!(
            result.unwrap_err(),
            MessageCipherError::AuthenticationFailed
        );
    }

    #[test]
    fn modified_sender_or_message_id_is_rejected() {
        let cipher = cipher_with_byte(7);
        let encrypted = encrypt_sample(&cipher);

        let wrong_sender = cipher.decrypt("conversation-001", "bob", "message-001", &encrypted);

        let wrong_message = cipher.decrypt("conversation-001", "alice", "message-002", &encrypted);

        assert_eq!(
            wrong_sender.unwrap_err(),
            MessageCipherError::AuthenticationFailed
        );
        assert_eq!(
            wrong_message.unwrap_err(),
            MessageCipherError::AuthenticationFailed
        );
    }

    #[test]
    fn every_encryption_uses_a_fresh_random_nonce() {
        let cipher = cipher_with_byte(7);
        let first = encrypt_sample(&cipher);
        let second = encrypt_sample(&cipher);

        assert_ne!(first.nonce(), second.nonce());
        assert_ne!(first.ciphertext(), second.ciphertext());
    }

    #[test]
    fn invalid_metadata_is_rejected() {
        let cipher = cipher_with_byte(7);

        let result = cipher.encrypt("", "alice", "message-001", b"hello");

        assert_eq!(result.unwrap_err(), MessageCipherError::InvalidMetadata);
    }

    #[test]
    fn oversized_plaintext_is_rejected() {
        let cipher = cipher_with_byte(7);
        let plaintext = vec![0u8; MAX_PLAINTEXT_LEN + 1];

        let result = cipher.encrypt("conversation-001", "alice", "message-001", &plaintext);

        assert_eq!(result.unwrap_err(), MessageCipherError::MessageTooLarge);
    }

    #[test]
    fn invalid_ciphertext_length_is_rejected() {
        let result = EncryptedMessage::from_parts([0u8; NONCE_LEN], vec![1, 2, 3]);

        assert_eq!(
            result.unwrap_err(),
            MessageCipherError::InvalidCiphertextLength
        );
    }
}

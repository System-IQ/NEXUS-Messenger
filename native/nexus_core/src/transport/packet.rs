use crate::crypto::EncryptedMessage;

use super::types::PeerId;

const PROTOCOL_VERSION: u16 = 1;
const MAX_METADATA_FIELD: usize = 256;
const MAX_CIPHERTEXT_SIZE: usize = 1024 * 1024 + 16;
const NONCE_SIZE: usize = 24;
const FIXED_HEADER_SIZE: usize = 4 + 2 + (2 * 4) + NONCE_SIZE + 4;
const MAX_PACKET_SIZE: usize = FIXED_HEADER_SIZE + (MAX_METADATA_FIELD * 4) + MAX_CIPHERTEXT_SIZE;

/// Encrypted application envelope shared by supported transports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportPacket {
    protocol_version: u16,
    conversation_id: String,
    sender: PeerId,
    recipient: PeerId,
    message_id: String,
    encrypted_message: EncryptedMessage,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PacketError {
    InvalidConversationId,
    InvalidMessageId,
    SameSenderAndRecipient,
    PacketTooLarge,
}

fn validate_metadata(value: &str) -> bool {
    !value.trim().is_empty()
        && value.len() <= MAX_METADATA_FIELD
        && !value.chars().any(char::is_control)
}

impl TransportPacket {
    pub fn new(
        conversation_id: impl Into<String>,
        sender: PeerId,
        recipient: PeerId,
        message_id: impl Into<String>,
        encrypted_message: EncryptedMessage,
    ) -> Result<Self, PacketError> {
        let conversation_id = conversation_id.into();
        let message_id = message_id.into();

        if !validate_metadata(&conversation_id) {
            return Err(PacketError::InvalidConversationId);
        }

        if !validate_metadata(&message_id) {
            return Err(PacketError::InvalidMessageId);
        }

        if sender == recipient {
            return Err(PacketError::SameSenderAndRecipient);
        }

        let packet_size = FIXED_HEADER_SIZE
            .saturating_add(encrypted_message.ciphertext().len())
            .saturating_add(conversation_id.len())
            .saturating_add(message_id.len())
            .saturating_add(sender.as_str().len())
            .saturating_add(recipient.as_str().len());

        if encrypted_message.ciphertext().len() > MAX_CIPHERTEXT_SIZE
            || packet_size > MAX_PACKET_SIZE
        {
            return Err(PacketError::PacketTooLarge);
        }

        Ok(Self {
            protocol_version: PROTOCOL_VERSION,
            conversation_id,
            sender,
            recipient,
            message_id,
            encrypted_message,
        })
    }

    pub fn protocol_version(&self) -> u16 {
        self.protocol_version
    }

    pub fn conversation_id(&self) -> &str {
        &self.conversation_id
    }

    pub fn sender(&self) -> &PeerId {
        &self.sender
    }

    pub fn recipient(&self) -> &PeerId {
        &self.recipient
    }

    pub fn message_id(&self) -> &str {
        &self.message_id
    }

    pub fn encrypted_message(&self) -> &EncryptedMessage {
        &self.encrypted_message
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::MessageCipher;
    use zeroize::Zeroizing;

    fn sample_encrypted_message() -> EncryptedMessage {
        let cipher = MessageCipher::new(Zeroizing::new([7u8; 32]));

        cipher
            .encrypt(
                "conversation-001",
                "peer-001",
                "message-001",
                b"encrypted test payload",
            )
            .unwrap()
    }

    fn sample_ids() -> (PeerId, PeerId) {
        (
            PeerId::new("peer-001").unwrap(),
            PeerId::new("peer-002").unwrap(),
        )
    }

    fn sample_packet() -> TransportPacket {
        let (sender, recipient) = sample_ids();

        TransportPacket::new(
            "conversation-001",
            sender,
            recipient,
            "message-001",
            sample_encrypted_message(),
        )
        .unwrap()
    }

    #[test]
    fn valid_packet_preserves_all_metadata() {
        let packet = sample_packet();

        assert_eq!(packet.protocol_version(), PROTOCOL_VERSION);
        assert_eq!(packet.conversation_id(), "conversation-001");
        assert_eq!(packet.sender().as_str(), "peer-001");
        assert_eq!(packet.recipient().as_str(), "peer-002");
        assert_eq!(packet.message_id(), "message-001");
    }

    #[test]
    fn empty_conversation_id_is_rejected() {
        let (sender, recipient) = sample_ids();

        let result = TransportPacket::new(
            " ",
            sender,
            recipient,
            "message-001",
            sample_encrypted_message(),
        );

        assert_eq!(result.unwrap_err(), PacketError::InvalidConversationId);
    }

    #[test]
    fn oversized_conversation_id_is_rejected() {
        let (sender, recipient) = sample_ids();

        let result = TransportPacket::new(
            "x".repeat(MAX_METADATA_FIELD + 1),
            sender,
            recipient,
            "message-001",
            sample_encrypted_message(),
        );

        assert_eq!(result.unwrap_err(), PacketError::InvalidConversationId);
    }

    #[test]
    fn empty_message_id_is_rejected() {
        let (sender, recipient) = sample_ids();

        let result = TransportPacket::new(
            "conversation-001",
            sender,
            recipient,
            " ",
            sample_encrypted_message(),
        );

        assert_eq!(result.unwrap_err(), PacketError::InvalidMessageId);
    }

    #[test]
    fn control_characters_are_rejected() {
        let (sender, recipient) = sample_ids();

        let result = TransportPacket::new(
            "conversation-001",
            sender,
            recipient,
            "message\n001",
            sample_encrypted_message(),
        );

        assert_eq!(result.unwrap_err(), PacketError::InvalidMessageId);
    }

    #[test]
    fn same_sender_and_recipient_are_rejected() {
        let peer = PeerId::new("peer-001").unwrap();

        let result = TransportPacket::new(
            "conversation-001",
            peer.clone(),
            peer,
            "message-001",
            sample_encrypted_message(),
        );

        assert_eq!(result.unwrap_err(), PacketError::SameSenderAndRecipient);
    }

    #[test]
    fn encrypted_payload_is_preserved() {
        let encrypted = sample_encrypted_message();
        let (sender, recipient) = sample_ids();

        let packet = TransportPacket::new(
            "conversation-001",
            sender,
            recipient,
            "message-001",
            encrypted.clone(),
        )
        .unwrap();

        assert_eq!(packet.encrypted_message(), &encrypted);
    }

    #[test]
    fn packet_metadata_matches_encryption_aad() {
        let cipher = MessageCipher::new(Zeroizing::new([7u8; 32]));

        let encrypted = cipher
            .encrypt(
                "conversation-001",
                "peer-001",
                "message-001",
                b"NEXUS transport test",
            )
            .unwrap();

        let (sender, recipient) = sample_ids();

        let packet = TransportPacket::new(
            "conversation-001",
            sender,
            recipient,
            "message-001",
            encrypted,
        )
        .unwrap();

        let plaintext = cipher
            .decrypt(
                packet.conversation_id(),
                packet.sender().as_str(),
                packet.message_id(),
                packet.encrypted_message(),
            )
            .unwrap();

        assert_eq!(plaintext, b"NEXUS transport test");
    }
}

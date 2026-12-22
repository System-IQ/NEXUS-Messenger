use crate::crypto::EncryptedMessage;

use super::{types::PeerId, PacketError, TransportPacket};

const MAGIC: &[u8; 4] = b"NEX1";
const PROTOCOL_VERSION: u16 = 1;

const NONCE_SIZE: usize = 24;
const TAG_SIZE: usize = 16;
const MAX_METADATA_FIELD: usize = 256;
const MAX_CIPHERTEXT_SIZE: usize = 1024 * 1024 + TAG_SIZE;

const FIXED_HEADER_SIZE: usize = 42;

const MAX_ENCODED_SIZE: usize = FIXED_HEADER_SIZE + (MAX_METADATA_FIELD * 4) + MAX_CIPHERTEXT_SIZE;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CodecError {
    InvalidMagic,
    UnsupportedProtocolVersion(u16),
    Truncated,
    InvalidLength,
    InvalidUtf8,
    InvalidPeerId,
    InvalidEncryptedMessage,
    InvalidPacket,
}

struct Reader<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], CodecError> {
        let end = self
            .position
            .checked_add(length)
            .ok_or(CodecError::InvalidLength)?;

        let result = self
            .data
            .get(self.position..end)
            .ok_or(CodecError::Truncated)?;

        self.position = end;
        Ok(result)
    }

    fn read_u16(&mut self) -> Result<u16, CodecError> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, CodecError> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn remaining(&self) -> usize {
        self.data.len() - self.position
    }
}

fn validate_field_length(length: usize) -> Result<(), CodecError> {
    if length == 0 || length > MAX_METADATA_FIELD {
        return Err(CodecError::InvalidLength);
    }

    Ok(())
}

fn encode_string(output: &mut Vec<u8>, value: &str) {
    output.extend_from_slice(value.as_bytes());
}

pub fn encode(packet: &TransportPacket) -> Result<Vec<u8>, CodecError> {
    let conversation = packet.conversation_id().as_bytes();
    let sender = packet.sender().as_str().as_bytes();
    let recipient = packet.recipient().as_str().as_bytes();
    let message_id = packet.message_id().as_bytes();

    for length in [
        conversation.len(),
        sender.len(),
        recipient.len(),
        message_id.len(),
    ] {
        validate_field_length(length)?;
    }

    let ciphertext = packet.encrypted_message().ciphertext();

    if ciphertext.len() < TAG_SIZE || ciphertext.len() > MAX_CIPHERTEXT_SIZE {
        return Err(CodecError::InvalidLength);
    }

    let total_size = FIXED_HEADER_SIZE
        .checked_add(conversation.len())
        .and_then(|n| n.checked_add(sender.len()))
        .and_then(|n| n.checked_add(recipient.len()))
        .and_then(|n| n.checked_add(message_id.len()))
        .and_then(|n| n.checked_add(ciphertext.len()))
        .ok_or(CodecError::InvalidLength)?;

    if total_size > MAX_ENCODED_SIZE {
        return Err(CodecError::InvalidLength);
    }

    let mut output = Vec::with_capacity(total_size);

    output.extend_from_slice(MAGIC);
    output.extend_from_slice(&packet.protocol_version().to_be_bytes());

    output.extend_from_slice(&(conversation.len() as u16).to_be_bytes());
    output.extend_from_slice(&(sender.len() as u16).to_be_bytes());
    output.extend_from_slice(&(recipient.len() as u16).to_be_bytes());
    output.extend_from_slice(&(message_id.len() as u16).to_be_bytes());

    output.extend_from_slice(packet.encrypted_message().nonce());
    output.extend_from_slice(&(ciphertext.len() as u32).to_be_bytes());

    encode_string(&mut output, packet.conversation_id());
    encode_string(&mut output, packet.sender().as_str());
    encode_string(&mut output, packet.recipient().as_str());
    encode_string(&mut output, packet.message_id());

    output.extend_from_slice(ciphertext);

    Ok(output)
}

pub fn decode(data: &[u8]) -> Result<TransportPacket, CodecError> {
    if data.len() > MAX_ENCODED_SIZE {
        return Err(CodecError::InvalidLength);
    }

    if data.len() < FIXED_HEADER_SIZE {
        return Err(CodecError::Truncated);
    }

    let mut reader = Reader::new(data);

    if reader.take(4)? != MAGIC {
        return Err(CodecError::InvalidMagic);
    }

    let version = reader.read_u16()?;

    if version != PROTOCOL_VERSION {
        return Err(CodecError::UnsupportedProtocolVersion(version));
    }

    let conversation_len = reader.read_u16()? as usize;
    let sender_len = reader.read_u16()? as usize;
    let recipient_len = reader.read_u16()? as usize;
    let message_len = reader.read_u16()? as usize;

    for length in [conversation_len, sender_len, recipient_len, message_len] {
        validate_field_length(length)?;
    }

    let mut nonce = [0u8; NONCE_SIZE];
    nonce.copy_from_slice(reader.take(NONCE_SIZE)?);

    let ciphertext_len = reader.read_u32()? as usize;

    if !(TAG_SIZE..=MAX_CIPHERTEXT_SIZE).contains(&ciphertext_len) {
        return Err(CodecError::InvalidLength);
    }

    let metadata_len = conversation_len
        .checked_add(sender_len)
        .and_then(|n| n.checked_add(recipient_len))
        .and_then(|n| n.checked_add(message_len))
        .ok_or(CodecError::InvalidLength)?;

    let expected_remaining = metadata_len
        .checked_add(ciphertext_len)
        .ok_or(CodecError::InvalidLength)?;

    if reader.remaining() != expected_remaining {
        return Err(CodecError::InvalidLength);
    }

    let conversation =
        std::str::from_utf8(reader.take(conversation_len)?).map_err(|_| CodecError::InvalidUtf8)?;

    let sender_text =
        std::str::from_utf8(reader.take(sender_len)?).map_err(|_| CodecError::InvalidUtf8)?;

    let recipient_text =
        std::str::from_utf8(reader.take(recipient_len)?).map_err(|_| CodecError::InvalidUtf8)?;

    let message_id =
        std::str::from_utf8(reader.take(message_len)?).map_err(|_| CodecError::InvalidUtf8)?;

    let sender = PeerId::new(sender_text).map_err(|_| CodecError::InvalidPeerId)?;

    let recipient = PeerId::new(recipient_text).map_err(|_| CodecError::InvalidPeerId)?;

    if sender.as_str() != sender_text || recipient.as_str() != recipient_text {
        return Err(CodecError::InvalidPeerId);
    }

    let ciphertext = reader.take(ciphertext_len)?.to_vec();

    if reader.remaining() != 0 {
        return Err(CodecError::InvalidLength);
    }

    let encrypted_message = EncryptedMessage::from_parts(nonce, ciphertext)
        .map_err(|_| CodecError::InvalidEncryptedMessage)?;

    TransportPacket::new(
        conversation,
        sender,
        recipient,
        message_id,
        encrypted_message,
    )
    .map_err(|error| match error {
        PacketError::PacketTooLarge => CodecError::InvalidLength,
        _ => CodecError::InvalidPacket,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::MessageCipher;
    use zeroize::Zeroizing;

    fn sample_packet() -> TransportPacket {
        let cipher = MessageCipher::new(Zeroizing::new([7u8; 32]));

        let encrypted = cipher
            .encrypt(
                "conversation-001",
                "peer-001",
                "message-001",
                b"NEXUS codec test",
            )
            .unwrap();

        TransportPacket::new(
            "conversation-001",
            PeerId::new("peer-001").unwrap(),
            PeerId::new("peer-002").unwrap(),
            "message-001",
            encrypted,
        )
        .unwrap()
    }

    #[test]
    fn encode_decode_round_trip() {
        let original = sample_packet();

        let encoded = encode(&original).unwrap();
        let decoded = decode(&encoded).unwrap();

        assert_eq!(decoded, original);
    }

    #[test]
    fn encoded_packet_has_correct_magic() {
        let encoded = encode(&sample_packet()).unwrap();

        assert_eq!(&encoded[..4], MAGIC);
    }

    #[test]
    fn invalid_magic_is_rejected() {
        let mut encoded = encode(&sample_packet()).unwrap();
        encoded[0] ^= 0xFF;

        assert_eq!(decode(&encoded), Err(CodecError::InvalidMagic));
    }

    #[test]
    fn unsupported_version_is_rejected() {
        let mut encoded = encode(&sample_packet()).unwrap();
        encoded[5] = 2;

        assert_eq!(
            decode(&encoded),
            Err(CodecError::UnsupportedProtocolVersion(2))
        );
    }

    #[test]
    fn truncated_packet_is_rejected() {
        let mut encoded = encode(&sample_packet()).unwrap();
        encoded.pop();

        assert_eq!(decode(&encoded), Err(CodecError::InvalidLength));
    }

    #[test]
    fn incomplete_header_is_rejected() {
        assert_eq!(decode(b"NEX1"), Err(CodecError::Truncated));
    }

    #[test]
    fn zero_metadata_length_is_rejected() {
        let mut encoded = encode(&sample_packet()).unwrap();

        // Conversation length occupies bytes 6 and 7.
        encoded[6] = 0;
        encoded[7] = 0;

        assert_eq!(decode(&encoded), Err(CodecError::InvalidLength));
    }

    #[test]
    fn oversized_metadata_length_is_rejected() {
        let mut encoded = encode(&sample_packet()).unwrap();

        encoded[6..8].copy_from_slice(&257u16.to_be_bytes());

        assert_eq!(decode(&encoded), Err(CodecError::InvalidLength));
    }

    #[test]
    fn invalid_ciphertext_length_is_rejected() {
        let mut encoded = encode(&sample_packet()).unwrap();

        // Ciphertext length starts at byte 38.
        encoded[38..42].copy_from_slice(&15u32.to_be_bytes());
        encoded.truncate(FIXED_HEADER_SIZE + 15);

        assert_eq!(decode(&encoded), Err(CodecError::InvalidLength));
    }

    #[test]
    fn invalid_utf8_is_rejected() {
        let mut encoded = encode(&sample_packet()).unwrap();

        // Metadata starts at byte 42.
        encoded[42] = 0xFF;

        assert_eq!(decode(&encoded), Err(CodecError::InvalidUtf8));
    }

    #[test]
    fn trailing_bytes_are_rejected() {
        let mut encoded = encode(&sample_packet()).unwrap();
        encoded.push(0);

        assert_eq!(decode(&encoded), Err(CodecError::InvalidLength));
    }

    #[test]
    fn oversized_encoded_input_is_rejected() {
        let encoded = vec![0u8; MAX_ENCODED_SIZE + 1];

        assert_eq!(decode(&encoded), Err(CodecError::InvalidLength));
    }

    #[test]
    fn non_canonical_peer_id_is_rejected() {
        let mut encoded = encode(&sample_packet()).unwrap();

        let conversation_len = u16::from_be_bytes([encoded[6], encoded[7]]) as usize;

        let sender_len = u16::from_be_bytes([encoded[8], encoded[9]]) as usize;

        let sender_start = FIXED_HEADER_SIZE + conversation_len;

        encoded.insert(sender_start, b' ');

        let new_sender_len = (sender_len + 1) as u16;
        encoded[8..10].copy_from_slice(&new_sender_len.to_be_bytes());

        assert_eq!(decode(&encoded), Err(CodecError::InvalidPeerId));
    }
}

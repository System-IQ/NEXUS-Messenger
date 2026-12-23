//! Wire format for an encrypted delivery envelope.

use vodozemac::olm::OlmMessage;
use vodozemac::Curve25519PublicKey;

const MAGIC: &[u8; 4] = b"NXEN";
const VERSION: u8 = 1;
const HEADER_LEN: usize = 4 + 1 + 32 + 1 + 4;
const CURVE_KEY_LEN: usize = 32;
const MAX_CIPHERTEXT_LEN: usize = 1_000_000;

#[derive(Debug, PartialEq, Eq)]
pub enum EnvelopeError {
    InvalidMagic,
    UnsupportedVersion,
    Truncated,
    InvalidType,
    InvalidCiphertextLength,
    InvalidSenderKey,
    InvalidOlmMessage,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    sender_curve25519: [u8; CURVE_KEY_LEN],
    olm_message_type: u8,
    olm_ciphertext: Vec<u8>,
}

impl Envelope {
    pub fn from_olm(sender: &Curve25519PublicKey, msg: &OlmMessage) -> Self {
        let (msg_type, ct) = msg.to_parts();
        Self {
            sender_curve25519: sender.to_bytes(),
            olm_message_type: msg_type as u8,
            olm_ciphertext: ct,
        }
    }

    pub fn to_olm(&self) -> Result<OlmMessage, EnvelopeError> {
        OlmMessage::from_parts(self.olm_message_type as usize, &self.olm_ciphertext)
            .map_err(|_| EnvelopeError::InvalidOlmMessage)
    }

    pub fn sender_curve25519(&self) -> Result<Curve25519PublicKey, EnvelopeError> {
        Curve25519PublicKey::from_slice(&self.sender_curve25519)
            .map_err(|_| EnvelopeError::InvalidSenderKey)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + self.olm_ciphertext.len());
        out.extend_from_slice(MAGIC);
        out.push(VERSION);
        out.extend_from_slice(&self.sender_curve25519);
        out.push(self.olm_message_type);
        out.extend_from_slice(&(self.olm_ciphertext.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.olm_ciphertext);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, EnvelopeError> {
        if bytes.len() < HEADER_LEN { return Err(EnvelopeError::Truncated); }
        if &bytes[0..4] != MAGIC { return Err(EnvelopeError::InvalidMagic); }
        if bytes[4] != VERSION { return Err(EnvelopeError::UnsupportedVersion); }

        let mut sender = [0u8; CURVE_KEY_LEN];
        sender.copy_from_slice(&bytes[5..37]);

        let msg_type = bytes[37];
        if msg_type > 1 { return Err(EnvelopeError::InvalidType); }

        let ct_len = u32::from_le_bytes([bytes[38], bytes[39], bytes[40], bytes[41]]) as usize;
        if ct_len == 0 || ct_len > MAX_CIPHERTEXT_LEN {
            return Err(EnvelopeError::InvalidCiphertextLength);
        }
        if bytes.len() != HEADER_LEN + ct_len { return Err(EnvelopeError::Truncated); }

        Ok(Self {
            sender_curve25519: sender,
            olm_message_type: msg_type,
            olm_ciphertext: bytes[42..].to_vec(),
        })
    }
}

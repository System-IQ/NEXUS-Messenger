//! Typed message: [kind:1][id:16][content...]

use rand::{rngs::OsRng, RngCore};

pub const ID_LEN: usize = 16;
const HEADER_LEN: usize = 1 + ID_LEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MessageKind {
    Text = 0,
    Ack = 1,
    Read = 2,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub kind: MessageKind,
    pub id: [u8; ID_LEN],
    pub content: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum MessageError {
    TooShort,
    UnknownKind(u8),
}

impl Message {
    pub fn text(id: [u8; ID_LEN], content: Vec<u8>) -> Self {
        Self { kind: MessageKind::Text, id, content }
    }

    pub fn ack(id: [u8; ID_LEN]) -> Self {
        Self { kind: MessageKind::Ack, id, content: Vec::new() }
    }

    pub fn read(id: [u8; ID_LEN]) -> Self {
        Self { kind: MessageKind::Read, id, content: Vec::new() }
    }

    pub fn new_id() -> [u8; ID_LEN] {
        let mut b = [0u8; ID_LEN];
        OsRng.fill_bytes(&mut b);
        b
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + self.content.len());
        out.push(self.kind as u8);
        out.extend_from_slice(&self.id);
        out.extend_from_slice(&self.content);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, MessageError> {
        if bytes.len() < HEADER_LEN { return Err(MessageError::TooShort); }
        let kind = match bytes[0] {
            0 => MessageKind::Text,
            1 => MessageKind::Ack,
            2 => MessageKind::Read,
            other => return Err(MessageError::UnknownKind(other)),
        };
        let mut id = [0u8; ID_LEN];
        id.copy_from_slice(&bytes[1..HEADER_LEN]);
        Ok(Self { kind, id, content: bytes[HEADER_LEN..].to_vec() })
    }
}

pub mod envelope;
pub mod message;
pub mod outbox;

use crate::crypto::olm::OlmSession;
use crate::prekeys::PrekeyBundle;
use crate::transport::iroh_runtime::{IrohPeer, IrohTransport};
use crate::Identity;

use iroh::EndpointAddr;
use vodozemac::olm::OlmMessage;
use vodozemac::Curve25519PublicKey;

pub use envelope::{Envelope, EnvelopeError};
pub use message::{Message, MessageKind, MessageError};
pub use outbox::{OutboxStore, PendingRow};

#[derive(Debug)]
pub enum DeliveryError {
    Envelope(EnvelopeError),
    Crypto(String),
    Transport(String),
    Storage(String),
    Message(MessageError),
    ExpectedPreKey,
    BundleVerificationFailed,
    InvalidBundleKey,
}

impl std::fmt::Display for DeliveryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DeliveryError::Envelope(e) => write!(f, "envelope: {:?}", e),
            DeliveryError::Crypto(s) => write!(f, "crypto: {}", s),
            DeliveryError::Transport(s) => write!(f, "transport: {}", s),
            DeliveryError::Storage(s) => write!(f, "storage: {}", s),
            DeliveryError::Message(e) => write!(f, "message: {:?}", e),
            DeliveryError::ExpectedPreKey => write!(f, "expected PreKey message"),
            DeliveryError::BundleVerificationFailed => write!(f, "bundle verification failed"),
            DeliveryError::InvalidBundleKey => write!(f, "invalid bundle key"),
        }
    }
}

impl std::error::Error for DeliveryError {}

impl From<EnvelopeError> for DeliveryError {
    fn from(e: EnvelopeError) -> Self { DeliveryError::Envelope(e) }
}

impl From<crate::prekeys::PrekeyError> for DeliveryError {
    fn from(_: crate::prekeys::PrekeyError) -> Self { DeliveryError::BundleVerificationFailed }
}

pub struct DeliveryConnection {
    peer: IrohPeer,
}

impl DeliveryConnection {
    pub fn remote_id(&self) -> iroh::EndpointId { self.peer.remote_id() }
}

pub struct DeliveryService {
    identity: Identity,
    transport: IrohTransport,
}

impl DeliveryService {
    pub async fn bind(identity: Identity) -> Result<Self, DeliveryError> {
        let transport = IrohTransport::bind().await
            .map_err(|e| DeliveryError::Transport(e.to_string()))?;
        Ok(Self { identity, transport })
    }

    pub fn identity(&self) -> &Identity { &self.identity }
    pub fn identity_mut(&mut self) -> &mut Identity { &mut self.identity }
    pub fn transport(&self) -> &IrohTransport { &self.transport }
    pub fn address(&self) -> EndpointAddr { self.transport.address() }

    pub async fn send_first(
        &self,
        peer_addr: EndpointAddr,
        peer_bundle: &PrekeyBundle,
        peer_ed25519: &[u8; 32],
        plaintext: &[u8],
    ) -> Result<(DeliveryConnection, OlmSession), DeliveryError> {
        peer_bundle.verify(peer_ed25519)?;

        let peer_curve = Curve25519PublicKey::from_slice(peer_bundle.identity_key())
            .map_err(|_| DeliveryError::InvalidBundleKey)?;
        let peer_otk = Curve25519PublicKey::from_slice(peer_bundle.one_time_key())
            .map_err(|_| DeliveryError::InvalidBundleKey)?;

        let mut session = self.identity.olm_account()
            .create_outbound_session(peer_curve, peer_otk)
            .map_err(|e| DeliveryError::Crypto(e.to_string()))?;

        let olm_msg = session.encrypt(plaintext)
            .map_err(|e| DeliveryError::Crypto(e.to_string()))?;

        let envelope = Envelope::from_olm(&self.identity.curve25519_key(), &olm_msg);
        let wire = envelope.encode();

        let peer = self.transport.connect(peer_addr).await
            .map_err(|e| DeliveryError::Transport(e.to_string()))?;
        peer.send(&wire).await
            .map_err(|e| DeliveryError::Transport(e.to_string()))?;

        Ok((DeliveryConnection { peer }, session))
    }

    pub async fn receive_first(&mut self)
        -> Result<(DeliveryConnection, OlmSession, Vec<u8>), DeliveryError>
    {
        let peer = self.transport.accept().await
            .map_err(|e| DeliveryError::Transport(e.to_string()))?
            .ok_or_else(|| DeliveryError::Transport("endpoint closed".into()))?;

        let wire = peer.receive().await
            .map_err(|e| DeliveryError::Transport(e.to_string()))?;

        let envelope = Envelope::decode(&wire)?;
        let olm_msg = envelope.to_olm()?;
        let peer_curve = envelope.sender_curve25519()?;

        let prekey = match &olm_msg {
            OlmMessage::PreKey(p) => p.clone(),
            _ => return Err(DeliveryError::ExpectedPreKey),
        };

        let (session, plaintext) = self.identity.olm_account_mut()
            .create_inbound_session(peer_curve, &prekey)
            .map_err(|e| DeliveryError::Crypto(e.to_string()))?;

        Ok((DeliveryConnection { peer }, session, plaintext))
    }

    pub async fn send_followup(
        &self,
        conn: &DeliveryConnection,
        session: &mut OlmSession,
        plaintext: &[u8],
    ) -> Result<(), DeliveryError> {
        let olm_msg = session.encrypt(plaintext)
            .map_err(|e| DeliveryError::Crypto(e.to_string()))?;
        let envelope = Envelope::from_olm(&self.identity.curve25519_key(), &olm_msg);
        let wire = envelope.encode();
        conn.peer.send(&wire).await
            .map_err(|e| DeliveryError::Transport(e.to_string()))?;
        Ok(())
    }

    pub async fn receive_followup(
        &self,
        conn: &DeliveryConnection,
        session: &mut OlmSession,
    ) -> Result<Vec<u8>, DeliveryError> {
        let wire = conn.peer.receive().await
            .map_err(|e| DeliveryError::Transport(e.to_string()))?;
        let envelope = Envelope::decode(&wire)?;
        let olm_msg = envelope.to_olm()?;
        let plaintext = session.decrypt(&olm_msg)
            .map_err(|e| DeliveryError::Crypto(e.to_string()))?;
        Ok(plaintext)
    }

    pub fn queue_send(
        &self,
        outbox: &OutboxStore,
        peer_bundle: &PrekeyBundle,
        peer_ed25519: &[u8; 32],
        plaintext: &[u8],
    ) -> Result<String, DeliveryError> {
        peer_bundle.verify(peer_ed25519)?;
        let id = OutboxStore::new_id();
        let row = PendingRow {
            id: id.clone(),
            recipient_ed25519: *peer_ed25519,
            recipient_curve: *peer_bundle.identity_key(),
            recipient_otk: *peer_bundle.one_time_key(),
            bundle_signature: *peer_bundle.signature(),
            plaintext: plaintext.to_vec(),
        };
        outbox.insert_pending(&row).map_err(|e| DeliveryError::Storage(e.to_string()))?;
        Ok(id)
    }

    pub async fn resume_pending(
        &self,
        outbox: &OutboxStore,
        peer_addr: EndpointAddr,
    ) -> Result<usize, DeliveryError> {
        let pending = outbox.list_pending().map_err(|e| DeliveryError::Storage(e.to_string()))?;
        let mut sent = 0usize;
        let mut held = Vec::new();
        for row in pending {
            let bundle = PrekeyBundle::from_parts(row.recipient_curve, row.recipient_otk, row.bundle_signature);
            if bundle.verify(&row.recipient_ed25519).is_err() { continue; }
            let res = self.send_first(peer_addr.clone(), &bundle, &row.recipient_ed25519, &row.plaintext).await;
            if let Ok(pair) = res {
                outbox.mark_sent(&row.id).map_err(|e| DeliveryError::Storage(e.to_string()))?;
                sent += 1;
                held.push(pair);
            }
        }
        // Give the peer time to consume stream data before closing connections.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        drop(held);
        Ok(sent)
    }

    /// Send a text message; returns its message id.
    pub async fn send_text(
        &self,
        conn: &DeliveryConnection,
        session: &mut OlmSession,
        text: &[u8],
    ) -> Result<[u8; 16], DeliveryError> {
        let id = Message::new_id();
        let msg = Message::text(id, text.to_vec());
        self.send_followup(conn, session, &msg.encode()).await?;
        Ok(id)
    }

    /// Receive a Text message and auto-reply with ACK. Returns (msg_id, text).
    pub async fn receive_and_ack(
        &self,
        conn: &DeliveryConnection,
        session: &mut OlmSession,
    ) -> Result<([u8; 16], Vec<u8>), DeliveryError> {
        let bytes = self.receive_followup(conn, session).await?;
        let msg = Message::decode(&bytes).map_err(DeliveryError::Message)?;
        match msg.kind {
            MessageKind::Text => {
                let ack = Message::ack(msg.id);
                self.send_followup(conn, session, &ack.encode()).await?;
                Ok((msg.id, msg.content))
            }
            other => Err(DeliveryError::Message(MessageError::UnknownKind(other as u8))),
        }
    }

    /// Receive an ACK; returns the acknowledged message id.
    pub async fn receive_ack(
        &self,
        conn: &DeliveryConnection,
        session: &mut OlmSession,
    ) -> Result<[u8; 16], DeliveryError> {
        let bytes = self.receive_followup(conn, session).await?;
        let msg = Message::decode(&bytes).map_err(DeliveryError::Message)?;
        match msg.kind {
            MessageKind::Ack => Ok(msg.id),
            other => Err(DeliveryError::Message(MessageError::UnknownKind(other as u8))),
        }
    }
}

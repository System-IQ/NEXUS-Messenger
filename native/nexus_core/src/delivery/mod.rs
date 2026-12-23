pub mod envelope;

use crate::crypto::olm::OlmSession;
use crate::prekeys::PrekeyBundle;
use crate::transport::iroh_runtime::{IrohPeer, IrohTransport};
use crate::Identity;

use iroh::EndpointAddr;
use vodozemac::olm::OlmMessage;
use vodozemac::Curve25519PublicKey;

pub use envelope::{Envelope, EnvelopeError};

#[derive(Debug)]
pub enum DeliveryError {
    Envelope(EnvelopeError),
    Crypto(String),
    Transport(String),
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
}

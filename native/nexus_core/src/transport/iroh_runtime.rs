use iroh::endpoint::presets;
use iroh::{Endpoint, EndpointAddr, EndpointId};
use std::error::Error;
use tokio::io::AsyncWriteExt;

pub const NEXUS_ALPN: &[u8] = b"nexus/1";
pub const MAX_FRAME_SIZE: usize = 1_048_592;

type RuntimeResult<T> = Result<T, Box<dyn Error + Send + Sync>>;

/// Owns one real Iroh endpoint.
pub struct IrohTransport {
    endpoint: Endpoint,
}

impl IrohTransport {
    /// Creates and binds a new Iroh endpoint.
    pub async fn bind() -> RuntimeResult<Self> {
        let endpoint = Endpoint::builder(presets::N0)
            .alpns(vec![NEXUS_ALPN.to_vec()])
            .bind()
            .await?;

        Ok(Self { endpoint })
    }

    pub async fn bind_with_secret(secret_bytes: [u8; 32]) -> RuntimeResult<Self> {
        let secret_key = iroh::SecretKey::from_bytes(&secret_bytes);
        let endpoint = Endpoint::builder(presets::N0)
            .secret_key(secret_key)
            .alpns(vec![NEXUS_ALPN.to_vec()])
            .bind()
            .await?;
        Ok(Self { endpoint })
    }

    /// Returns this endpoint's Iroh identity.
    pub fn id(&self) -> EndpointId {
        self.endpoint.id()
    }

    /// Returns the address that another Iroh endpoint can use.
    pub fn address(&self) -> EndpointAddr {
        self.endpoint.addr()
    }

    /// Connects to another endpoint.
    pub async fn connect(&self, address: EndpointAddr) -> RuntimeResult<IrohPeer> {
        let connection = self.endpoint.connect(address, NEXUS_ALPN).await?;
        Ok(IrohPeer { connection })
    }

    /// Waits for one incoming connection.
    pub async fn accept(&self) -> RuntimeResult<Option<IrohPeer>> {
        let Some(incoming) = self.endpoint.accept().await else {
            return Ok(None);
        };

        let connection = incoming.await?;
        Ok(Some(IrohPeer { connection }))
    }

    /// Closes this endpoint.
    pub async fn close(&self) {
        self.endpoint.close().await;
    }
}

/// An established QUIC connection to another Iroh endpoint.
pub struct IrohPeer {
    connection: iroh::endpoint::Connection,
}

impl IrohPeer {
    /// Returns the remote Iroh endpoint identity.
    pub fn remote_id(&self) -> EndpointId {
        self.connection.remote_id()
    }

    /// Sends one payload over a new bidirectional QUIC stream.
    pub async fn send(&self, payload: &[u8]) -> RuntimeResult<()> {
        if payload.len() > MAX_FRAME_SIZE {
            return Err("NEXUS frame exceeds maximum size".into());
        }

        let (mut send, _receive) = self.connection.open_bi().await?;
        send.write_all(payload).await?;
        send.finish()?;

        Ok(())
    }

    /// Receives one payload from an incoming bidirectional QUIC stream.
    pub async fn receive(&self) -> RuntimeResult<Vec<u8>> {
        let (_send, mut receive) = self.connection.accept_bi().await?;
        let payload = receive.read_to_end(MAX_FRAME_SIZE).await?;
        Ok(payload)
    }

    /// Waits until this connection is closed.
    pub async fn closed(&self) {
        self.connection.closed().await;
    }
}

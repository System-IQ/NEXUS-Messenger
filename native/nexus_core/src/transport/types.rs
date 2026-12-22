use std::fmt;
use std::str::FromStr;

/// Stable identifier for a configured transport instance.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TransportId(String);

/// Stable NEXUS peer identifier derived from the identity fingerprint.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PeerId(String);

/// Unique identifier for one transport connection attempt/session.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ConnectionId(String);

/// The underlying transport technology.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TransportKind {
    Iroh,
    Matrix,
}

/// How the transport currently reaches the remote peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ConnectionPath {
    Direct,
    Relay,
    Server,
    Unknown,
}

/// Lifecycle state of a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ConnectionState {
    New,
    Connecting,
    Authenticating,
    Connected,
    Reconnecting,
    Closing,
    Closed,
    Failed,
}

/// Error returned when an identifier is empty or invalid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentifierError {
    field: &'static str,
}

impl IdentifierError {
    fn new(field: &'static str) -> Self {
        Self { field }
    }

    pub fn field(&self) -> &'static str {
        self.field
    }
}

impl fmt::Display for IdentifierError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} must not be empty or contain invalid characters",
            self.field
        )
    }
}

impl std::error::Error for IdentifierError {}

fn validate_identifier(value: String, field: &'static str) -> Result<String, IdentifierError> {
    let trimmed = value.trim();

    if trimmed.is_empty() || trimmed.len() > 256 || trimmed.chars().any(char::is_control) {
        return Err(IdentifierError::new(field));
    }

    Ok(trimmed.to_owned())
}

macro_rules! impl_identifier {
    ($type_name:ident, $field_name:literal) => {
        impl $type_name {
            pub fn new(value: impl Into<String>) -> Result<Self, IdentifierError> {
                Ok(Self(validate_identifier(value.into(), $field_name)?))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $type_name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl FromStr for $type_name {
            type Err = IdentifierError;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                Self::new(value)
            }
        }
    };
}

impl_identifier!(TransportId, "transport_id");
impl_identifier!(PeerId, "peer_id");
impl_identifier!(ConnectionId, "connection_id");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_accept_valid_values() {
        assert_eq!(
            TransportId::new("iroh-primary").unwrap().as_str(),
            "iroh-primary"
        );
        assert_eq!(PeerId::new("peer-001").unwrap().as_str(), "peer-001");
        assert_eq!(
            ConnectionId::new("connection-001").unwrap().as_str(),
            "connection-001"
        );
    }

    #[test]
    fn identifiers_reject_empty_values() {
        assert!(TransportId::new("").is_err());
        assert!(PeerId::new("   ").is_err());
        assert!(ConnectionId::new("").is_err());
    }

    #[test]
    fn identifiers_reject_values_over_256_bytes() {
        let value = "a".repeat(257);

        assert!(TransportId::new(value.clone()).is_err());
        assert!(PeerId::new(value.clone()).is_err());
        assert!(ConnectionId::new(value).is_err());
    }

    #[test]
    fn identifiers_reject_control_characters() {
        assert!(TransportId::new("iroh\nprimary").is_err());
        assert!(PeerId::new("peer\t001").is_err());
        assert!(ConnectionId::new("connection\0").is_err());
    }

    #[test]
    fn identifiers_trim_outer_whitespace() {
        let id = TransportId::new("  iroh-primary  ").unwrap();

        assert_eq!(id.as_str(), "iroh-primary");
    }

    #[test]
    fn identifiers_support_string_parsing() {
        let id: PeerId = "peer-001".parse().unwrap();

        assert_eq!(id.as_str(), "peer-001");
    }

    #[test]
    fn transport_kinds_are_distinct() {
        assert_ne!(TransportKind::Iroh, TransportKind::Matrix);
    }

    #[test]
    fn connection_paths_are_distinct() {
        assert_ne!(ConnectionPath::Direct, ConnectionPath::Relay);
        assert_ne!(ConnectionPath::Server, ConnectionPath::Unknown);
    }

    #[test]
    fn connection_states_are_distinct() {
        assert_ne!(ConnectionState::New, ConnectionState::Connected);
        assert_ne!(ConnectionState::Connected, ConnectionState::Closed);
        assert_ne!(ConnectionState::Failed, ConnectionState::Reconnecting);
    }
}

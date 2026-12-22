# NEXUS Messenger Architecture

## 1. Architecture
Fully decentralized peer-to-peer messaging.

No central authority for user accounts or message ownership.

## 2. Application Layers

### Flutter Application
- User interface
- Chat management
- Contacts
- Settings

### Rust Core
- Peer identity
- Cryptographic operations
- Peer-to-peer networking
- Message protocol
- Message delivery

### Distributed Storage
- Encrypted local storage
- Peer replication
- Encrypted recovery backups

## 3. Identity
Every user owns a cryptographic identity.
Private keys must remain under user control.

## 4. Messaging
- End-to-end encryption
- Message identifiers
- Delivery states
- UTC timestamps
- Local-time display

## 5. Recovery
Identity recovery must work after reinstall.
Message history recovery requires encrypted replicated backups.

## 6. Network
- Peer discovery
- Direct peer connections
- Relay support
- Store-and-forward delivery

## 7. Engineering Rules
- No placeholder implementations.
- No fake message delivery.
- No plaintext private keys.
- No central message database.
- Every completed layer must have a real implementation.

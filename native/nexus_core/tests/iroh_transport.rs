use nexus_core::{
    crypto::{
        complete_handshake, EncryptedMessage, HandshakeHello, HandshakeProof, KeyExchangeKeyPair,
    },
    Identity,
};

use iroh::endpoint::presets;
use iroh::Endpoint;
use tokio::io::AsyncWriteExt;
use tokio::time::{timeout, Duration};

const ALPN: &[u8] = b"nexus/1";
const NONCE_LEN: usize = 24;

#[tokio::test]
async fn authenticated_encrypted_message_over_real_quic() {
    // -------------------------------------------------
    // 1. Generate two independent NEXUS identities.
    // -------------------------------------------------

    let alice = Identity::generate();
    let bob = Identity::generate();

    let alice_public = alice.public_identity();
    let bob_public = bob.public_identity();

    assert_ne!(alice_public, bob_public);

    // -------------------------------------------------
    // 2. Perform the real authenticated key handshake.
    // -------------------------------------------------

    let alice_ephemeral = KeyExchangeKeyPair::generate();
    let bob_ephemeral = KeyExchangeKeyPair::generate();

    let alice_hello = HandshakeHello::create(&alice, &alice_ephemeral);

    let bob_hello = HandshakeHello::create(&bob, &bob_ephemeral);

    let alice_proof = HandshakeProof::sign(&alice, &alice_hello, &bob_hello)
        .expect("Alice handshake signature failed");

    let bob_proof = HandshakeProof::sign(&bob, &bob_hello, &alice_hello)
        .expect("Bob handshake signature failed");

    let alice_keys = complete_handshake(
        &alice,
        alice_ephemeral,
        &alice_hello,
        &bob_hello,
        &bob_proof,
        &bob_public,
    )
    .expect("Alice must authenticate Bob");

    let bob_keys = complete_handshake(
        &bob,
        bob_ephemeral,
        &bob_hello,
        &alice_hello,
        &alice_proof,
        &alice_public,
    )
    .expect("Bob must authenticate Alice");

    // Directional keys must match across the two peers.
    assert_eq!(alice_keys.send_key(), bob_keys.receive_key());

    assert_eq!(alice_keys.receive_key(), bob_keys.send_key());

    let (alice_sender, _alice_receiver) = alice_keys.into_message_ciphers();

    let (_bob_sender, bob_receiver) = bob_keys.into_message_ciphers();

    // -------------------------------------------------
    // 3. Encrypt a real NEXUS message.
    // -------------------------------------------------

    let conversation_id = "conversation-integration-001";
    let sender_id = alice_public.fingerprint_hex();
    let message_id = "message-integration-001";

    let plaintext = b"Real authenticated encrypted NEXUS message";

    let encrypted = alice_sender
        .encrypt(conversation_id, &sender_id, message_id, plaintext)
        .expect("Message encryption failed");

    // Wire format: 24-byte nonce followed by ciphertext.
    let mut wire_message = Vec::new();

    wire_message.extend_from_slice(encrypted.nonce());
    wire_message.extend_from_slice(encrypted.ciphertext());

    assert!(
        !wire_message
            .windows(plaintext.len())
            .any(|part| part == plaintext),
        "Plaintext must not appear in the transmitted payload"
    );

    // -------------------------------------------------
    // 4. Create two independent real Iroh endpoints.
    // -------------------------------------------------

    let endpoint_a = Endpoint::builder(presets::N0)
        .alpns(vec![ALPN.to_vec()])
        .bind()
        .await
        .expect("Endpoint A bind failed");

    let endpoint_b = Endpoint::builder(presets::N0)
        .alpns(vec![ALPN.to_vec()])
        .bind()
        .await
        .expect("Endpoint B bind failed");

    let expected_a_id = endpoint_a.id();
    let expected_b_id = endpoint_b.id();
    let endpoint_b_addr = endpoint_b.addr();

    // -------------------------------------------------
    // 5. B accepts a real QUIC connection and receives.
    // -------------------------------------------------

    let receiver = tokio::spawn(async move {
        let incoming = endpoint_b.accept().await.expect("No incoming connection");

        let connection = incoming.await.expect("Incoming QUIC connection failed");

        let remote_id = connection.remote_id();

        let (_send, mut receive) = connection
            .accept_bi()
            .await
            .expect("Failed to accept QUIC stream");

        let bytes = receive
            .read_to_end(1_048_592)
            .await
            .expect("Failed to receive payload");

        endpoint_b.close().await;

        (remote_id, bytes)
    });

    // -------------------------------------------------
    // 6. A connects to B and transmits ciphertext.
    // -------------------------------------------------

    let connection = timeout(
        Duration::from_secs(60),
        endpoint_a.connect(endpoint_b_addr, ALPN),
    )
    .await
    .expect("QUIC connection timed out")
    .expect("QUIC connection failed");

    assert_eq!(connection.remote_id(), expected_b_id);

    let (mut send, _receive) = connection
        .open_bi()
        .await
        .expect("Failed to open QUIC stream");

    send.write_all(&wire_message)
        .await
        .expect("Failed to transmit ciphertext");

    send.finish().expect("Failed to finish QUIC stream");

    // -------------------------------------------------
    // 7. Verify the actual remote endpoint and payload.
    // -------------------------------------------------

    let (remote_id, received_bytes) = timeout(Duration::from_secs(60), receiver)
        .await
        .expect("Receiver timed out")
        .expect("Receiver task failed");

    assert_eq!(remote_id, expected_a_id);

    assert!(received_bytes.len() > NONCE_LEN);

    // -------------------------------------------------
    // 8. Reconstruct and decrypt at the receiving side.
    // -------------------------------------------------

    let nonce: [u8; NONCE_LEN] = received_bytes[..NONCE_LEN]
        .try_into()
        .expect("Invalid nonce length");

    let received_encrypted =
        EncryptedMessage::from_parts(nonce, received_bytes[NONCE_LEN..].to_vec())
            .expect("Invalid encrypted message");

    let decrypted = bob_receiver
        .decrypt(conversation_id, &sender_id, message_id, &received_encrypted)
        .expect("Bob could not authenticate and decrypt message");

    assert_eq!(decrypted, plaintext);

    // -------------------------------------------------
    // 9. Tampering must be rejected.
    // -------------------------------------------------

    let mut corrupted_ciphertext = received_encrypted.ciphertext().to_vec();

    corrupted_ciphertext[0] ^= 0x01;

    let corrupted_message =
        EncryptedMessage::from_parts(*received_encrypted.nonce(), corrupted_ciphertext)
            .expect("Corrupted message structure should still parse");

    assert!(
        bob_receiver
            .decrypt(conversation_id, &sender_id, message_id, &corrupted_message,)
            .is_err(),
        "Tampered ciphertext must be rejected"
    );

    // Changing authenticated metadata must also fail.
    assert!(
        bob_receiver
            .decrypt(
                "wrong-conversation",
                &sender_id,
                message_id,
                &received_encrypted,
            )
            .is_err(),
        "Wrong conversation ID must be rejected"
    );

    endpoint_a.close().await;

    println!("PASS: Two independent Iroh endpoints connected.");
    println!("PASS: NEXUS identities authenticated.");
    println!("PASS: Directional session keys matched.");
    println!("PASS: Encrypted payload crossed QUIC.");
    println!("PASS: Receiver decrypted the original message.");
    println!("PASS: Modified ciphertext was rejected.");
    println!("PASS: Modified message metadata was rejected.");
}

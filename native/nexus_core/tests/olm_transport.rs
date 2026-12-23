//! Integration test: Olm-encrypted messages over real Iroh QUIC.
//!
//! Verifies:
//! - Two OlmAccounts establish a session
//! - PreKey message crosses real QUIC, Bob creates inbound session
//! - Normal message crosses same connection/session, Bob decrypts
//!
//! No mocks. Real vodozemac, real Iroh endpoints, real QUIC streams.

use nexus_core::crypto::olm::OlmAccount;
use vodozemac::olm::OlmMessage;

use iroh::endpoint::presets;
use iroh::Endpoint;
use tokio::io::AsyncWriteExt;
use tokio::time::{timeout, Duration};

const ALPN: &[u8] = b"nexus/1";
const MAX_READ: usize = 1_048_576;

/// Wire format: 1 byte message type + ciphertext bytes.
fn encode_olm(msg: &OlmMessage) -> Vec<u8> {
    let (msg_type, ct) = msg.to_parts();
    let mut wire = Vec::with_capacity(1 + ct.len());
    wire.push(msg_type as u8);
    wire.extend_from_slice(&ct);
    wire
}

fn decode_olm(bytes: &[u8]) -> Result<OlmMessage, Box<dyn std::error::Error>> {
    if bytes.is_empty() {
        return Err("empty payload".into());
    }
    let msg_type = bytes[0] as usize;
    let msg = OlmMessage::from_parts(msg_type, &bytes[1..])?;
    Ok(msg)
}

#[tokio::test]
async fn olm_prekey_and_normal_over_real_quic() -> Result<(), Box<dyn std::error::Error>> {
    // --------------------------------------------------
    // 1. Two Olm accounts
    // --------------------------------------------------
    let alice = OlmAccount::new();
    let alice_identity_key = alice.curve25519_key();
    let mut bob = OlmAccount::new();
    bob.generate_one_time_keys(1);
    let bob_otk = bob.first_one_time_key().expect("bob otk");

    // --------------------------------------------------
    // 2. Alice creates outbound session
    // --------------------------------------------------
    let mut alice_sess = alice.create_outbound_session(bob.curve25519_key(), bob_otk)?;
    bob.mark_keys_as_published();

    // --------------------------------------------------
    // 3. Alice encrypts 2 messages: PreKey + Normal
    // --------------------------------------------------
    let pt1 = b"Hello Bob (PreKey over QUIC)";
    let wire_1 = encode_olm(&alice_sess.encrypt(pt1)?);

    let pt2 = b"Follow-up (Normal over QUIC)";
    let wire_2 = encode_olm(&alice_sess.encrypt(pt2)?);

    // --------------------------------------------------
    // 4. Two independent Iroh endpoints
    // --------------------------------------------------
    let endpoint_a = Endpoint::builder(presets::N0)
        .alpns(vec![ALPN.to_vec()])
        .bind()
        .await?;
    let endpoint_b = Endpoint::builder(presets::N0)
        .alpns(vec![ALPN.to_vec()])
        .bind()
        .await?;

    let endpoint_b_addr = endpoint_b.addr();

    // --------------------------------------------------
    // 5. Bob task: accept, decrypt both
    // --------------------------------------------------
    let receiver = tokio::spawn(async move {
        let incoming = endpoint_b.accept().await.expect("accept");
        let conn = incoming.await.expect("conn");

        // Stream 1: PreKey
        let (_s1, mut r1) = conn.accept_bi().await.expect("s1");
        let bytes_1 = r1.read_to_end(MAX_READ).await.expect("r1");
        let olm_1 = decode_olm(&bytes_1).expect("decode1");
        let prekey = match &olm_1 {
            OlmMessage::PreKey(p) => p.clone(),
            _ => panic!("expected PreKey"),
        };
        let (mut bob_sess, d1) = bob
            .create_inbound_session(alice_identity_key, &prekey)
            .expect("inbound");

        // Stream 2: Normal
        let (_s2, mut r2) = conn.accept_bi().await.expect("s2");
        let bytes_2 = r2.read_to_end(MAX_READ).await.expect("r2");
        let olm_2 = decode_olm(&bytes_2).expect("decode2");
        let d2 = bob_sess.decrypt(&olm_2).expect("decrypt2");

        endpoint_b.close().await;
        (d1, d2)
    });

    // --------------------------------------------------
    // 6. Alice: connect, send both streams
    // --------------------------------------------------
    let conn = timeout(
        Duration::from_secs(60),
        endpoint_a.connect(endpoint_b_addr, ALPN),
    )
    .await??;

    let (mut s1, _r1) = conn.open_bi().await?;
    s1.write_all(&wire_1).await?;
    s1.finish()?;

    let (mut s2, _r2) = conn.open_bi().await?;
    s2.write_all(&wire_2).await?;
    s2.finish()?;

    // --------------------------------------------------
    // 7. Verify
    // --------------------------------------------------
    let (d1, d2) = timeout(Duration::from_secs(60), receiver).await??;
    assert_eq!(d1, b"Hello Bob (PreKey over QUIC)");
    assert_eq!(d2, b"Follow-up (Normal over QUIC)");

    endpoint_a.close().await;

    Ok(())
}

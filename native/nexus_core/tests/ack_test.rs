use nexus_core::delivery::DeliveryService;
use nexus_core::prekeys::PrekeyBundle;
use nexus_core::Identity;
use tokio::time::{timeout, Duration};

#[tokio::test]
async fn send_text_receive_ack() -> Result<(), Box<dyn std::error::Error>> {
    timeout(Duration::from_secs(60), run()).await.map_err(|_| "timed out".to_string())?
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    // Bob
    let mut bob_id = Identity::generate();
    bob_id.olm_account_mut().generate_one_time_keys(1);
    let bob_otk = bob_id.olm_account().one_time_keys()[0];
    let bob_ed: [u8; 32] = *bob_id.public_identity().public_key();
    let bob_bundle = PrekeyBundle::create(&bob_id, bob_otk);

    let mut bob_service = DeliveryService::bind(bob_id).await?;
    let bob_addr = bob_service.address();

    // Bob task: receive text, auto-ACK, report what he got
    let bob_task = tokio::spawn(async move {
        let (conn, mut sess, _first) = bob_service.receive_first().await
            .map_err(|e| format!("receive_first: {:?}", e))?;
        let (msg_id, text) = bob_service.receive_and_ack(&conn, &mut sess).await
            .map_err(|e| format!("receive_and_ack: {:?}", e))?;
        tokio::time::sleep(Duration::from_millis(500)).await;
        Ok::<_, String>((msg_id, text))
    });

    // Alice
    let alice_id = Identity::generate();
    let alice_service = DeliveryService::bind(alice_id).await?;

    let (conn, mut sess) = alice_service
        .send_first(bob_addr, &bob_bundle, &bob_ed, b"__handshake__")
        .await?;

    let sent_id = alice_service.send_text(&conn, &mut sess, b"hello with ack").await?;
    let ack_id = alice_service.receive_ack(&conn, &mut sess).await?;
    assert_eq!(ack_id, sent_id, "ACK must carry the same message id");

    let (bob_id, bob_text) = timeout(Duration::from_secs(30), bob_task)
        .await.map_err(|_| "bob timeout".to_string())?
        .map_err(|e| format!("join: {}", e))?
        .map_err(|e| format!("task: {}", e))?;

    assert_eq!(bob_id, sent_id);
    assert_eq!(bob_text, b"hello with ack");

    Ok(())
}

#[test]
fn message_encode_decode() {
    use nexus_core::delivery::Message;
    let id = [7u8; 16];
    let m = Message::text(id, b"hi".to_vec());
    let bytes = m.encode();
    let d = Message::decode(&bytes).unwrap();
    assert_eq!(d, m);

    let ack = Message::ack(id);
    assert_eq!(Message::decode(&ack.encode()).unwrap().kind, nexus_core::delivery::MessageKind::Ack);
}

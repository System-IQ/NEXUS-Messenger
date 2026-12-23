use nexus_core::delivery::DeliveryService;
use nexus_core::prekeys::PrekeyBundle;
use nexus_core::Identity;
use tokio::time::{timeout, Duration};

#[tokio::test]
async fn full_bidirectional_delivery() -> Result<(), Box<dyn std::error::Error>> {
    timeout(Duration::from_secs(60), run_delivery())
        .await
        .map_err(|_| "test timed out".to_string())?
}

async fn run_delivery() -> Result<(), Box<dyn std::error::Error>> {
    let mut bob_id = Identity::generate();
    bob_id.olm_account_mut().generate_one_time_keys(1);
    let bob_otk = bob_id.olm_account().one_time_keys()[0];
    let bob_curve = bob_id.curve25519_key();
    let bob_ed: [u8; 32] = *bob_id.public_identity().public_key();
    let bob_bundle = PrekeyBundle::create(&bob_id, bob_otk);

    let mut bob_service = DeliveryService::bind(bob_id).await?;
    let bob_addr = bob_service.address();

    let bob_task = tokio::spawn(async move {
        let (conn, mut session, plaintext) = bob_service
            .receive_first().await
            .map_err(|e| format!("bob receive_first: {:?}", e))?;

        assert_eq!(plaintext, b"hello from Alice");

        bob_service
            .send_followup(&conn, &mut session, b"hi back from Bob").await
            .map_err(|e| format!("bob send_followup: {:?}", e))?;

        tokio::time::sleep(Duration::from_millis(500)).await;
        Ok::<_, String>(())
    });

    let alice_id = Identity::generate();
    let alice_service = DeliveryService::bind(alice_id).await?;

    let (alice_conn, mut alice_session) = alice_service
        .send_first(bob_addr, &bob_bundle, &bob_ed, b"hello from Alice")
        .await?;

    let reply = alice_service
        .receive_followup(&alice_conn, &mut alice_session)
        .await?;
    assert_eq!(reply, b"hi back from Bob");

    timeout(Duration::from_secs(30), bob_task)
        .await
        .map_err(|_| "bob timeout".to_string())?
        .map_err(|e| format!("bob join: {}", e))?
        .map_err(|e| format!("bob task: {}", e))?;

    Ok(())
}

#[test]
fn envelope_round_trip() {
    use nexus_core::crypto::olm::OlmAccount;
    use nexus_core::delivery::Envelope;

    let alice = OlmAccount::new();
    let mut bob = OlmAccount::new();
    bob.generate_one_time_keys(1);
    let otk = bob.first_one_time_key().unwrap();
    let mut session = alice.create_outbound_session(bob.curve25519_key(), otk).unwrap();
    let real_msg = session.encrypt(b"hello").unwrap();

    let env = Envelope::from_olm(&alice.curve25519_key(), &real_msg);
    let wire = env.encode();
    let decoded = Envelope::decode(&wire).unwrap();
    assert_eq!(decoded.encode(), wire);
}

#[test]
fn envelope_rejects_bad_magic() {
    use nexus_core::delivery::Envelope;
    let mut wire = vec![0u8; 50];
    wire[0] = b'X';
    assert!(Envelope::decode(&wire).is_err());
}

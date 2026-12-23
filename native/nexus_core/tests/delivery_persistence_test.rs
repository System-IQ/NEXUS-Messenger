use nexus_core::delivery::outbox::OutboxStore;
use nexus_core::delivery::DeliveryService;
use nexus_core::prekeys::PrekeyBundle;
use nexus_core::Identity;
use tokio::time::{timeout, Duration};

#[tokio::test]
async fn queue_persist_and_resume_delivers() -> Result<(), Box<dyn std::error::Error>> {
    timeout(Duration::from_secs(90), run()).await.map_err(|_| "test timed out".to_string())?
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut bob_id = Identity::generate();
    bob_id.olm_account_mut().generate_one_time_keys(1);
    let bob_otk = bob_id.olm_account().one_time_keys()[0];
    let bob_ed: [u8; 32] = *bob_id.public_identity().public_key();
    let bob_bundle = PrekeyBundle::create(&bob_id, bob_otk);

    let mut bob_service = DeliveryService::bind(bob_id).await?;
    let bob_addr = bob_service.address();

    let alice_id = Identity::generate();
    let alice_service = DeliveryService::bind(alice_id).await?;
    let outbox = OutboxStore::open_in_memory()?;

    let id = alice_service.queue_send(&outbox, &bob_bundle, &bob_ed, b"queued message")?;
    assert_eq!(id.len(), 32);
    assert_eq!(outbox.list_pending()?.len(), 1);

    let bob_task = tokio::spawn(async move {
        let (_conn, _sess, pt) = bob_service.receive_first().await
            .map_err(|e| format!("bob receive_first: {:?}", e))?;
        Ok::<_, String>(pt)
    });

    let sent = alice_service.resume_pending(&outbox, bob_addr).await?;
    assert_eq!(sent, 1);

    let pt = timeout(Duration::from_secs(30), bob_task)
        .await.map_err(|_| "bob timeout".to_string())?
        .map_err(|e| format!("bob join: {}", e))?
        .map_err(|e| format!("bob task: {}", e))?;
    assert_eq!(pt, b"queued message");
    assert_eq!(outbox.list_pending()?.len(), 0);

    Ok(())
}

#[test]
fn queue_rejects_invalid_bundle() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let alice_service = rt.block_on(DeliveryService::bind(Identity::generate())).unwrap();

    let mut bob_id = Identity::generate();
    bob_id.olm_account_mut().generate_one_time_keys(1);
    let bob_otk = bob_id.olm_account().one_time_keys()[0];
    let bob_bundle = PrekeyBundle::create(&bob_id, bob_otk);

    let wrong_ed = [9u8; 32];
    let outbox = OutboxStore::open_in_memory().unwrap();

    let result = alice_service.queue_send(&outbox, &bob_bundle, &wrong_ed, b"hi");
    assert!(result.is_err());
    assert_eq!(outbox.list_pending().unwrap().len(), 0);
}

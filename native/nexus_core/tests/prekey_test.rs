use nexus_core::Identity;
use nexus_core::prekeys::PrekeyBundle;

#[test]
fn valid_bundle_verifies() {
    let mut identity = Identity::generate();
    identity.olm_account_mut().generate_one_time_keys(1);
    let otk = identity.olm_account().one_time_keys()[0];

    let bundle = PrekeyBundle::create(&identity, otk);
    let sender_ed = *identity.public_identity().public_key();

    assert!(bundle.verify(&sender_ed).is_ok());
    assert_eq!(bundle.identity_key(), &identity.curve25519_key().to_bytes());
    assert_eq!(bundle.one_time_key(), &otk.to_bytes());
}

#[test]
fn wrong_sender_ed25519_rejected() {
    let mut identity = Identity::generate();
    identity.olm_account_mut().generate_one_time_keys(1);
    let otk = identity.olm_account().one_time_keys()[0];
    let bundle = PrekeyBundle::create(&identity, otk);

    let other = Identity::generate();
    let other_ed = *other.public_identity().public_key();

    assert!(bundle.verify(&other_ed).is_err());
}

#[test]
fn two_identities_have_different_bundles() {
    let mut a = Identity::generate();
    a.olm_account_mut().generate_one_time_keys(1);
    let otk_a = a.olm_account().one_time_keys()[0];
    let bundle_a = PrekeyBundle::create(&a, otk_a);

    let mut b = Identity::generate();
    b.olm_account_mut().generate_one_time_keys(1);
    let otk_b = b.olm_account().one_time_keys()[0];
    let bundle_b = PrekeyBundle::create(&b, otk_b);

    assert_ne!(bundle_a.identity_key(), bundle_b.identity_key());
    assert_ne!(bundle_a.signature(), bundle_b.signature());
}

#[test]
fn bundle_can_start_olm_session() {
    // Full flow: Alice gets Bob's bundle, verifies, creates Olm session
    let alice = Identity::generate();
    let mut bob = Identity::generate();
    bob.olm_account_mut().generate_one_time_keys(1);
    let bob_otk = bob.olm_account().one_time_keys()[0];

    let bob_bundle = PrekeyBundle::create(&bob, bob_otk);
    let bob_ed = *bob.public_identity().public_key();
    assert!(bob_bundle.verify(&bob_ed).is_ok());

    let bob_identity_key =
        vodozemac::Curve25519PublicKey::from_slice(bob_bundle.identity_key()).unwrap();
    let bob_one_time_key =
        vodozemac::Curve25519PublicKey::from_slice(bob_bundle.one_time_key()).unwrap();

    let mut alice_sess = alice
        .olm_account()
        .create_outbound_session(bob_identity_key, bob_one_time_key)
        .expect("Alice creates outbound session from verified bundle");

    let msg = alice_sess.encrypt(b"hello via bundle").unwrap();

    // Bob side: receive PreKey message, create inbound session
    let prekey = match &msg {
        vodozemac::olm::OlmMessage::PreKey(p) => p.clone(),
        _ => panic!("first message must be PreKey"),
    };
    let alice_identity_key = alice.curve25519_key();
    let (mut bob_sess, plaintext) = bob
        .olm_account_mut()
        .create_inbound_session(alice_identity_key, &prekey)
        .expect("Bob decrypts");

    assert_eq!(plaintext, b"hello via bundle");
}

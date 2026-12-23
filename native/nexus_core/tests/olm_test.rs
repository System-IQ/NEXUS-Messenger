//! Real tests for the vodozemac wrapper.
//!
//! No mocks. No hardcoded fake data. Each test verifies a real
//! cryptographic property using vodozemac's actual operations.

use nexus_core::crypto::olm::OlmAccount;
use vodozemac::olm::OlmMessage;

fn make_pair() -> Result<(OlmAccount, OlmAccount, OlmAccount, OlmMessage), Box<dyn std::error::Error>> {
    // Returns: (alice, bob, charlie, prekey_msg)
    // Charlie is a third account used for cross-session tests.
    let alice = OlmAccount::new();
    let mut bob = OlmAccount::new();
    let charlie = OlmAccount::new();

    bob.generate_one_time_keys(1);
    let bob_otk = bob.first_one_time_key().expect("bob otk");

    let mut alice_sess = alice.create_outbound_session(bob.curve25519_key(), bob_otk)?;
    bob.mark_keys_as_published();

    // Generate the PreKey message that Bob will use to create his inbound session.
    let prekey_msg = alice_sess.encrypt(b"__handshake__")?;

    // We need to return the session too, but function signature returns account only.
    // For tests that need the session, we build it inside the test. This helper is
    // only useful for tests that don't need the pre-built session.
    //
    // To keep things simple, we DON'T use this helper below. Each test builds its
    // own setup explicitly (more readable, more honest).
    let _ = charlie;
    Ok((alice, bob, charlie, prekey_msg))
}

/// Property 1: A full handshake works.
/// Property 2: Bidirectional messaging works.
/// Property 3: Replaying the PreKey message is rejected.
#[test]
fn olm_handshake_and_exchange() -> Result<(), Box<dyn std::error::Error>> {
    let alice = OlmAccount::new();
    let mut bob = OlmAccount::new();

    bob.generate_one_time_keys(1);
    let bob_otk = bob.first_one_time_key().expect("bob must have an otk");

    let mut alice_sess = alice.create_outbound_session(bob.curve25519_key(), bob_otk)?;
    bob.mark_keys_as_published();

    // Alice -> Bob (PreKey)
    let msg1 = alice_sess.encrypt(b"hello Bob")?;
    let prekey = match &msg1 {
        OlmMessage::PreKey(p) => p.clone(),
        OlmMessage::Normal(_) => panic!("first message must be PreKey"),
    };

    let (mut bob_sess, pt1) = bob.create_inbound_session(alice.curve25519_key(), &prekey)?;
    assert_eq!(pt1, b"hello Bob");

    // Alice -> Bob (Normal)
    let msg2 = alice_sess.encrypt(b"second message")?;
    let pt2 = bob_sess.decrypt(&msg2)?;
    assert_eq!(pt2, b"second message");

    // Bob -> Alice (bidirectional)
    let msg3 = bob_sess.encrypt(b"reply from Bob")?;
    let pt3 = alice_sess.decrypt(&msg3)?;
    assert_eq!(pt3, b"reply from Bob");

    // Replay PreKey -> must fail (OTK already consumed)
    let replay = bob.create_inbound_session(alice.curve25519_key(), &prekey);
    assert!(replay.is_err(), "PreKey replay must be rejected");

    Ok(())
}

/// Property: 100 messages round-trip correctly.
/// This is a real volume test, not a mock.
#[test]
fn olm_full_simulation_100_messages() -> Result<(), Box<dyn std::error::Error>> {
    let alice = OlmAccount::new();
    let mut bob = OlmAccount::new();
    bob.generate_one_time_keys(1);
    let bob_otk = bob.first_one_time_key().expect("otk");

    let mut alice_sess = alice.create_outbound_session(bob.curve25519_key(), bob_otk)?;
    bob.mark_keys_as_published();

    // Handshake
    let hs = alice_sess.encrypt(b"__hs__")?;
    let prekey = match &hs {
        OlmMessage::PreKey(p) => p.clone(),
        _ => panic!("first must be PreKey"),
    };
    let (mut bob_sess, _) = bob.create_inbound_session(alice.curve25519_key(), &prekey)?;

    // 50 round-trips = 100 messages total
    for i in 0..50u32 {
        let a2b = format!("A->B #{}", i);
        let ct = alice_sess.encrypt(a2b.as_bytes())?;
        let pt = bob_sess.decrypt(&ct)?;
        assert_eq!(pt, a2b.as_bytes(), "A->B message {} corrupted", i);

        let b2a = format!("B->A #{}", i);
        let ct = bob_sess.encrypt(b2a.as_bytes())?;
        let pt = alice_sess.decrypt(&ct)?;
        assert_eq!(pt, b2a.as_bytes(), "B->A message {} corrupted", i);
    }

    Ok(())
}

/// Property: replaying a Normal message within the same session is rejected.
///
/// Olm's ratchet advances after each message. The key used to decrypt m1 is
/// consumed. A second decrypt of the same m1 must fail.
#[test]
fn olm_same_session_replay_rejected() -> Result<(), Box<dyn std::error::Error>> {
    let alice = OlmAccount::new();
    let mut bob = OlmAccount::new();
    bob.generate_one_time_keys(1);
    let bob_otk = bob.first_one_time_key().expect("otk");

    let mut alice_sess = alice.create_outbound_session(bob.curve25519_key(), bob_otk)?;
    bob.mark_keys_as_published();

    let hs = alice_sess.encrypt(b"__hs__")?;
    let prekey = match &hs {
        OlmMessage::PreKey(p) => p.clone(),
        _ => panic!(),
    };
    let (mut bob_sess, _) = bob.create_inbound_session(alice.curve25519_key(), &prekey)?;

    // Alice sends m1
    let m1 = alice_sess.encrypt(b"important message")?;

    // Bob decrypts once -> OK
    let pt = bob_sess.decrypt(&m1)?;
    assert_eq!(pt, b"important message");

    // Bob decrypts the SAME m1 again -> must fail
    let replay = bob_sess.decrypt(&m1);
    assert!(
        replay.is_err(),
        "same-session replay must be rejected"
    );

    Ok(())
}

/// Property: a message from one session cannot be read by another session.
#[test]
fn olm_cross_session_rejected() -> Result<(), Box<dyn std::error::Error>> {
    let alice = OlmAccount::new();
    let mut bob = OlmAccount::new();
    let mut charlie = OlmAccount::new();

    bob.generate_one_time_keys(1);
    charlie.generate_one_time_keys(1);
    let bob_otk = bob.first_one_time_key().expect("bob otk");
    let charlie_otk = charlie.first_one_time_key().expect("charlie otk");

    // Session A: Alice -> Bob
    let mut a_to_b = alice.create_outbound_session(bob.curve25519_key(), bob_otk)?;
    bob.mark_keys_as_published();

    let hs = a_to_b.encrypt(b"__hs__")?;
    let prekey = match &hs {
        OlmMessage::PreKey(p) => p.clone(),
        _ => panic!(),
    };
    let (mut b_from_a, _) = bob.create_inbound_session(alice.curve25519_key(), &prekey)?;

    // Session B: Charlie -> Alice (completely independent)
    let mut c_to_a = charlie.create_outbound_session(alice.curve25519_key(), charlie_otk)?;
    charlie.mark_keys_as_published();

    // Alice encrypts a message for Bob only
    let msg_for_bob = a_to_b.encrypt(b"for Bob only")?;

    // Bob (correct session) decrypts -> OK
    let pt = b_from_a.decrypt(&msg_for_bob)?;
    assert_eq!(pt, b"for Bob only");

    // Charlie (different session) tries to decrypt -> MUST FAIL
    let result = c_to_a.decrypt(&msg_for_bob);
    assert!(
        result.is_err(),
        "Charlie must not be able to decrypt Alice->Bob"
    );

    Ok(())
}

/// Property: message ordering within a session is preserved.
///
/// Olm guarantees the ratchet order. Sending 10 messages and decrypting them
/// in order must yield the exact same plaintexts in the same order.
#[test]
fn olm_message_order_preserved() -> Result<(), Box<dyn std::error::Error>> {
    let alice = OlmAccount::new();
    let mut bob = OlmAccount::new();
    bob.generate_one_time_keys(1);
    let bob_otk = bob.first_one_time_key().expect("otk");

    let mut alice_sess = alice.create_outbound_session(bob.curve25519_key(), bob_otk)?;
    bob.mark_keys_as_published();

    let hs = alice_sess.encrypt(b"__hs__")?;
    let prekey = match &hs {
        OlmMessage::PreKey(p) => p.clone(),
        _ => panic!(),
    };
    let (mut bob_sess, _) = bob.create_inbound_session(alice.curve25519_key(), &prekey)?;

    // Alice encrypts 10 messages
    let mut ciphertexts = Vec::new();
    for i in 0..10u32 {
        let msg = format!("order-{}", i);
        let ct = alice_sess.encrypt(msg.as_bytes())?;
        ciphertexts.push((i, ct));
    }

    // Bob decrypts in the same order -> plaintexts must match
    for (i, ct) in &ciphertexts {
        let pt = bob_sess.decrypt(ct)?;
        let expected = format!("order-{}", i);
        assert_eq!(pt, expected.as_bytes(), "order mismatch at {}", i);
    }

    Ok(())
}

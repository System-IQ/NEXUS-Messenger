use nexus_core::Identity;
use std::collections::HashSet;

#[test]
fn identity_with_olm_persists_and_restores() {
    let mut identity = Identity::generate();
    identity.olm_account_mut().generate_one_time_keys(5);
    let original_fp = identity.public_identity().fingerprint_hex();
    let original_curve = identity.curve25519_key().to_bytes();
    let original_otks: HashSet<[u8; 32]> = identity.olm_account().one_time_keys().iter().map(|k| k.to_bytes()).collect();
    assert_eq!(original_otks.len(), 5);

    let password = "StrongPassword2026!";
    let encrypted = identity.export_encrypted(password).unwrap();
    let restored = Identity::import_encrypted(&encrypted, password).unwrap();

    assert_eq!(restored.public_identity().fingerprint_hex(), original_fp);
    assert_eq!(restored.curve25519_key().to_bytes(), original_curve);
    let restored_otks: HashSet<[u8; 32]> = restored.olm_account().one_time_keys().iter().map(|k| k.to_bytes()).collect();
    assert_eq!(restored_otks, original_otks);
}

#[test]
fn wrong_password_rejects_new_format() {
    let identity = Identity::generate();
    let encrypted = identity.export_encrypted("StrongPassword2026!").unwrap();
    assert!(Identity::import_encrypted(&encrypted, "WrongPassword2026!").is_err());
}

#[test]
fn tampered_ciphertext_rejected() {
    let identity = Identity::generate();
    let mut encrypted = identity.export_encrypted("StrongPassword2026!").unwrap();
    let last = encrypted.len() - 1;
    encrypted[last] ^= 0x01;
    assert!(Identity::import_encrypted(&encrypted, "StrongPassword2026!").is_err());
}

#[test]
fn magic_tamper_rejected() {
    let identity = Identity::generate();
    let mut encrypted = identity.export_encrypted("StrongPassword2026!").unwrap();
    encrypted[0] ^= 0xFF;
    assert!(Identity::import_encrypted(&encrypted, "StrongPassword2026!").is_err());
}

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::panic::catch_unwind;
use std::path::Path;
use std::time::Duration;

use iroh::{EndpointAddr, EndpointId, SecretKey};
use tokio::time::timeout;

use crate::contacts::{from_hex_32, from_hex_64, to_hex, Contact, ContactStore};
use crate::delivery::{Envelope, Message, MessageKind};
use crate::prekeys::PrekeyBundle;
use crate::storage::{load_identity, save_identity};
use crate::transport::iroh_runtime::IrohTransport;
use crate::Identity;

const IDENTITY_FILE: &str = "identity.enc";

fn ok_json(s: String) -> *mut c_char {
    CString::new(s)
        .unwrap_or_else(|_| CString::new(r#"{"ok":false,"error":"nul"}"#).unwrap())
        .into_raw()
}

fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn err(msg: &str) -> *mut c_char {
    ok_json(format!(r#"{{"ok":false,"error":"{}"}}"#, escape(msg)))
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn load_or_create(dir: &Path, password: &str) -> Result<(Identity, bool), String> {
    if password.len() < 12 {
        return Err("كلمة المرور قصيرة جدًا (12 حرفًا على الأقل)".into());
    }
    let path = dir.join(IDENTITY_FILE);
    if path.exists() {
        let id = load_identity(&path, password)
            .map_err(|e| format!("فشل الفتح (كلمة مرور خاطئة؟): {:?}", e))?;
        Ok((id, false))
    } else {
        let id = Identity::generate();
        save_identity(&id, &path, password)
            .map_err(|e| format!("فشل الحفظ: {:?}", e))?;
        Ok((id, true))
    }
}

#[no_mangle]
pub extern "C" fn nexus_ensure_identity(
    dir_c: *const c_char,
    password_c: *const c_char,
) -> *mut c_char {
    let result = catch_unwind(|| -> Result<String, String> {
        if dir_c.is_null() || password_c.is_null() {
            return Err("null argument".into());
        }
        let dir_str = unsafe { CStr::from_ptr(dir_c) }
            .to_str()
            .map_err(|_| "invalid utf8 dir".to_string())?;
        let password = unsafe { CStr::from_ptr(password_c) }
            .to_str()
            .map_err(|_| "invalid utf8 pw".to_string())?;
        let (identity, created) = load_or_create(Path::new(dir_str), password)?;
        let pub_id = identity.public_identity();
        Ok(format!(
            r#"{{"ok":true,"created":{},"fingerprint_hex":"{}","public_key_hex":"{}"}}"#,
            created,
            pub_id.fingerprint_hex(),
            to_hex(pub_id.public_key())
        ))
    });
    match result {
        Ok(Ok(j)) => ok_json(j),
        Ok(Err(e)) => err(&e),
        Err(_) => err("Rust panic"),
    }
}

#[no_mangle]
pub extern "C" fn nexus_get_my_card(
    dir_c: *const c_char,
    password_c: *const c_char,
) -> *mut c_char {
    let result = catch_unwind(|| -> Result<String, String> {
        if dir_c.is_null() || password_c.is_null() {
            return Err("null argument".into());
        }
        let dir_str = unsafe { CStr::from_ptr(dir_c) }
            .to_str()
            .map_err(|_| "utf8".to_string())?;
        let password = unsafe { CStr::from_ptr(password_c) }
            .to_str()
            .map_err(|_| "utf8".to_string())?;
        let dir = Path::new(dir_str);
        let (mut identity, _) = load_or_create(dir, password)?;

        if identity.olm_account().one_time_keys().is_empty() {
            identity.olm_account_mut().generate_one_time_keys(10);
            save_identity(&identity, &dir.join(IDENTITY_FILE), password)
                .map_err(|e| format!("save otks: {:?}", e))?;
        }

        let otk = identity.olm_account().one_time_keys()[0];
        let bundle = PrekeyBundle::create(&identity, otk);

        let sk = SecretKey::from_bytes(&identity.iroh_secret_key());
        let endpoint_id = EndpointId::from(sk.public()).to_string();

        let pub_id = identity.public_identity();
        Ok(format!(
            r#"{{"ok":true,"fingerprint_hex":"{}","public_key_hex":"{}","endpoint_id":"{}","curve_identity_hex":"{}","one_time_key_hex":"{}","bundle_signature_hex":"{}"}}"#,
            pub_id.fingerprint_hex(),
            to_hex(pub_id.public_key()),
            endpoint_id,
            to_hex(bundle.identity_key()),
            to_hex(bundle.one_time_key()),
            to_hex(bundle.signature()),
        ))
    });
    match result {
        Ok(Ok(j)) => ok_json(j),
        Ok(Err(e)) => err(&e),
        Err(_) => err("Rust panic"),
    }
}

#[no_mangle]
pub extern "C" fn nexus_add_contact(
    dir_c: *const c_char,
    password_c: *const c_char,
    card_json_c: *const c_char,
    name_c: *const c_char,
) -> *mut c_char {
    let result = catch_unwind(|| -> Result<String, String> {
        if dir_c.is_null() || password_c.is_null() || card_json_c.is_null() || name_c.is_null() {
            return Err("null argument".into());
        }
        let dir_str = unsafe { CStr::from_ptr(dir_c) }.to_str().map_err(|_| "utf8")?;
        let password = unsafe { CStr::from_ptr(password_c) }.to_str().map_err(|_| "utf8")?;
        let card = unsafe { CStr::from_ptr(card_json_c) }.to_str().map_err(|_| "utf8")?;
        let name = unsafe { CStr::from_ptr(name_c) }.to_str().map_err(|_| "utf8")?;
        let dir = Path::new(dir_str);
        let _ = load_or_create(dir, password)?;

        let field = |key: &str| -> Result<String, String> {
            let needle = format!("\"{}\":\"", key);
            let start = card
                .find(&needle)
                .ok_or_else(|| format!("card missing {}", key))?
                + needle.len();
            let rest = &card[start..];
            let end = rest.find('"').ok_or_else(|| format!("card bad {}", key))?;
            Ok(rest[..end].to_string())
        };

        let fp = field("fingerprint_hex")?;
        let ed_hex = field("public_key_hex")?;
        let endpoint_id = field("endpoint_id")?;
        let curve_hex = field("curve_identity_hex")?;
        let otk_hex = field("one_time_key_hex")?;
        let sig_hex = field("bundle_signature_hex")?;

        let ed = from_hex_32(&ed_hex)?;
        let curve = from_hex_32(&curve_hex)?;
        let otk = from_hex_32(&otk_hex)?;
        let sig = from_hex_64(&sig_hex)?;

        let bundle = PrekeyBundle::from_parts(curve, otk, sig);
        bundle
            .verify(&ed)
            .map_err(|_| "توقيع البطاقة غير صالح".to_string())?;
        let _: EndpointId = endpoint_id
            .parse()
            .map_err(|_| "endpoint_id غير صالح")?;

        let store = ContactStore::open(dir).map_err(|e| format!("db: {}", e))?;
        store
            .upsert_contact(&Contact {
                fingerprint: fp.clone(),
                name: name.to_string(),
                ed25519_hex: ed_hex,
                endpoint_id,
                curve_identity_hex: curve_hex,
                one_time_key_hex: otk_hex,
                signature_hex: sig_hex,
                session_pickle: None,
            })
            .map_err(|e| format!("db: {}", e))?;

        Ok(format!(
            r#"{{"ok":true,"fingerprint_hex":"{}"}}"#,
            escape(&fp)
        ))
    });
    match result {
        Ok(Ok(j)) => ok_json(j),
        Ok(Err(e)) => err(&e),
        Err(_) => err("Rust panic"),
    }
}

#[no_mangle]
pub extern "C" fn nexus_list_contacts(dir_c: *const c_char) -> *mut c_char {
    let result = catch_unwind(|| -> Result<String, String> {
        if dir_c.is_null() {
            return Err("null".into());
        }
        let dir_str = unsafe { CStr::from_ptr(dir_c) }.to_str().map_err(|_| "utf8")?;
        let store = ContactStore::open(Path::new(dir_str)).map_err(|e| format!("db: {}", e))?;
        let list = store.list_contacts().map_err(|e| format!("db: {}", e))?;
        let items: Vec<String> = list
            .iter()
            .map(|c| {
                format!(
                    r#"{{"fingerprint":"{}","name":"{}","endpoint_id":"{}"}}"#,
                    escape(&c.fingerprint),
                    escape(&c.name),
                    escape(&c.endpoint_id)
                )
            })
            .collect();
        Ok(format!(
            r#"{{"ok":true,"contacts":[{}]}}"#,
            items.join(",")
        ))
    });
    match result {
        Ok(Ok(j)) => ok_json(j),
        Ok(Err(e)) => err(&e),
        Err(_) => err("Rust panic"),
    }
}

#[no_mangle]
pub extern "C" fn nexus_list_messages(
    dir_c: *const c_char,
    peer_fp_c: *const c_char,
) -> *mut c_char {
    let result = catch_unwind(|| -> Result<String, String> {
        if dir_c.is_null() || peer_fp_c.is_null() {
            return Err("null".into());
        }
        let dir_str = unsafe { CStr::from_ptr(dir_c) }.to_str().map_err(|_| "utf8")?;
        let peer_fp = unsafe { CStr::from_ptr(peer_fp_c) }.to_str().map_err(|_| "utf8")?;
        let store = ContactStore::open(Path::new(dir_str)).map_err(|e| format!("db: {}", e))?;
        let rows = store.list_messages(peer_fp).map_err(|e| format!("db: {}", e))?;
        let items: Vec<String> = rows
            .iter()
            .map(|r| {
                format!(
                    r#"{{"id":"{}","direction":"{}","body":"{}","created_ms":{}}}"#,
                    escape(&r.id),
                    escape(&r.direction),
                    escape(&r.body),
                    r.created_ms
                )
            })
            .collect();
        Ok(format!(
            r#"{{"ok":true,"messages":[{}]}}"#,
            items.join(",")
        ))
    });
    match result {
        Ok(Ok(j)) => ok_json(j),
        Ok(Err(e)) => err(&e),
        Err(_) => err("Rust panic"),
    }
}

#[no_mangle]
pub extern "C" fn nexus_send_text(
    dir_c: *const c_char,
    password_c: *const c_char,
    peer_fp_c: *const c_char,
    text_c: *const c_char,
) -> *mut c_char {
    let result = catch_unwind(|| -> Result<String, String> {
        if dir_c.is_null() || password_c.is_null() || peer_fp_c.is_null() || text_c.is_null() {
            return Err("null".into());
        }
        let dir_str = unsafe { CStr::from_ptr(dir_c) }.to_str().map_err(|_| "utf8")?;
        let password = unsafe { CStr::from_ptr(password_c) }.to_str().map_err(|_| "utf8")?;
        let peer_fp = unsafe { CStr::from_ptr(peer_fp_c) }.to_str().map_err(|_| "utf8")?;
        let text = unsafe { CStr::from_ptr(text_c) }.to_str().map_err(|_| "utf8")?;
        let dir = Path::new(dir_str);

        let (identity, _) = load_or_create(dir, password)?;
        let store = ContactStore::open(dir).map_err(|e| format!("db: {}", e))?;
        let contact = store
            .get_contact(peer_fp)
            .map_err(|e| format!("db: {}", e))?
            .ok_or_else(|| "جهة الاتصال غير موجودة".to_string())?;

        let ed = from_hex_32(&contact.ed25519_hex)?;
        let curve = from_hex_32(&contact.curve_identity_hex)?;
        let otk = from_hex_32(&contact.one_time_key_hex)?;
        let sig = from_hex_64(&contact.signature_hex)?;

        let bundle = PrekeyBundle::from_parts(curve, otk, sig);
        bundle
            .verify(&ed)
            .map_err(|_| "توقيع جهة الاتصال غير صالح".to_string())?;

        let endpoint_id: EndpointId = contact
            .endpoint_id
            .parse()
            .map_err(|_| "endpoint_id غير صالح")?;
        let addr: EndpointAddr = endpoint_id.into();

        let runtime = rt();
        let (session_pickle, msg_id_hex) = runtime.block_on(async {
            let transport = IrohTransport::bind_with_secret(identity.iroh_secret_key())
                .await
                .map_err(|e| format!("bind: {}", e))?;
            let peer = transport
                .connect(addr)
                .await
                .map_err(|e| format!("connect: {}", e))?;

            let mut session = if let Some(p) = &contact.session_pickle {
                identity
                    .unpickle_session(p)
                    .map_err(|e| format!("unpickle: {:?}", e))?
            } else {
                let peer_curve = vodozemac::Curve25519PublicKey::from_slice(&curve)
                    .map_err(|_| "curve".to_string())?;
                let peer_otk = vodozemac::Curve25519PublicKey::from_slice(&otk)
                    .map_err(|_| "otk".to_string())?;
                identity
                    .olm_account()
                    .create_outbound_session(peer_curve, peer_otk)
                    .map_err(|e| format!("outbound: {}", e))?
            };

            let id = Message::new_id();
            let msg = Message::text(id, text.as_bytes().to_vec());
            let olm = session
                .encrypt(&msg.encode())
                .map_err(|e| format!("enc: {}", e))?;
            let env = Envelope::from_olm(&identity.curve25519_key(), &olm);
            peer.send(&env.encode())
                .await
                .map_err(|e| format!("send: {}", e))?;

            let reply_wire = peer
                .receive()
                .await
                .map_err(|e| format!("recv ack: {}", e))?;
            let reply_env =
                Envelope::decode(&reply_wire).map_err(|e| format!("env: {:?}", e))?;
            let reply_olm =
                reply_env.to_olm().map_err(|e| format!("olm: {:?}", e))?;
            let reply_pt = session
                .decrypt(&reply_olm)
                .map_err(|e| format!("dec ack: {}", e))?;
            let reply_msg =
                Message::decode(&reply_pt).map_err(|e| format!("msg: {:?}", e))?;
            if reply_msg.kind != MessageKind::Ack {
                return Err("expected ACK".to_string());
            }
            if reply_msg.id != id {
                return Err("ACK id mismatch".to_string());
            }

            let pickle = identity.pickle_session(&session);
            tokio::time::sleep(Duration::from_millis(400)).await;
            drop(peer);
            transport.close().await;
            Ok::<_, String>((pickle, to_hex(&id)))
        })?;

        store
            .update_session(peer_fp, &session_pickle)
            .map_err(|e| format!("db: {}", e))?;
        store
            .save_message(&msg_id_hex, peer_fp, "out", text)
            .map_err(|e| format!("db: {}", e))?;

        Ok(format!(
            r#"{{"ok":true,"msg_id":"{}","delivered":true}}"#,
            msg_id_hex
        ))
    });
    match result {
        Ok(Ok(j)) => ok_json(j),
        Ok(Err(e)) => err(&e),
        Err(_) => err("Rust panic"),
    }
}

#[no_mangle]
pub extern "C" fn nexus_receive_once(
    dir_c: *const c_char,
    password_c: *const c_char,
    timeout_secs: u64,
) -> *mut c_char {
    let result = catch_unwind(|| -> Result<String, String> {
        if dir_c.is_null() || password_c.is_null() {
            return Err("null".into());
        }
        let dir_str = unsafe { CStr::from_ptr(dir_c) }.to_str().map_err(|_| "utf8")?;
        let password = unsafe { CStr::from_ptr(password_c) }.to_str().map_err(|_| "utf8")?;
        let dir = Path::new(dir_str);
        let (identity, _) = load_or_create(dir, password)?;
        let store = ContactStore::open(dir).map_err(|e| format!("db: {}", e))?;

        let runtime = rt();
        let outcome = runtime.block_on(async move {
            let mut identity = identity;
            let transport = IrohTransport::bind_with_secret(identity.iroh_secret_key())
                .await
                .map_err(|e| format!("bind: {}", e))?;

            let accept = timeout(Duration::from_secs(timeout_secs), transport.accept()).await;
            let peer = match accept {
                Err(_) => {
                    transport.close().await;
                    return Ok::<Option<(String, String)>, String>(None);
                }
                Ok(Ok(Some(p))) => p,
                Ok(Ok(None)) => {
                    transport.close().await;
                    return Ok(None);
                }
                Ok(Err(e)) => {
                    transport.close().await;
                    return Err(format!("accept: {}", e));
                }
            };

            let wire = peer.receive().await.map_err(|e| format!("recv: {}", e))?;
            let env = Envelope::decode(&wire).map_err(|e| format!("env: {:?}", e))?;
            let olm = env.to_olm().map_err(|e| format!("olm: {:?}", e))?;
            let peer_curve = env
                .sender_curve25519()
                .map_err(|e| format!("curve: {:?}", e))?;
            let peer_curve_hex = to_hex(&peer_curve.to_bytes());

            let contact = store
                .find_by_curve(&peer_curve_hex)
                .map_err(|e| format!("db: {}", e))?
                .ok_or_else(|| "المرسل غير موجود في جهات الاتصال".to_string())?;

            let (mut session, plaintext_bytes) = if let Some(p) = &contact.session_pickle {
                let mut s = identity
                    .unpickle_session(p)
                    .map_err(|e| format!("unpickle: {:?}", e))?;
                let pt = s.decrypt(&olm).map_err(|e| format!("dec: {}", e))?;
                (s, pt)
            } else {
                let prekey = match &olm {
                    vodozemac::olm::OlmMessage::PreKey(pk) => pk.clone(),
                    _ => return Err("expected PreKey message".into()),
                };
                let (s, pt) = identity
                    .olm_account_mut()
                    .create_inbound_session(peer_curve, &prekey)
                    .map_err(|e| format!("inbound: {}", e))?;
                save_identity(&identity, &dir.join(IDENTITY_FILE), password)
                    .map_err(|e| format!("save id: {:?}", e))?;
                (s, pt)
            };

            let msg =
                Message::decode(&plaintext_bytes).map_err(|e| format!("msg: {:?}", e))?;
            let text = String::from_utf8_lossy(&msg.content).to_string();
            let id_hex = to_hex(&msg.id);

            if msg.kind == MessageKind::Text {
                let ack = Message::ack(msg.id);
                let olm_ack = session
                    .encrypt(&ack.encode())
                    .map_err(|e| format!("enc ack: {}", e))?;
                let env_ack = Envelope::from_olm(&identity.curve25519_key(), &olm_ack);
                peer.send(&env_ack.encode())
                    .await
                    .map_err(|e| format!("send ack: {}", e))?;
            }

            let pickle = identity.pickle_session(&session);
            store
                .update_session(&contact.fingerprint, &pickle)
                .map_err(|e| format!("db: {}", e))?;
            store
                .save_message(&id_hex, &contact.fingerprint, "in", &text)
                .map_err(|e| format!("db: {}", e))?;

            tokio::time::sleep(Duration::from_millis(400)).await;
            drop(peer);
            transport.close().await;
            Ok(Some((contact.fingerprint, text)))
        });

        match outcome {
            Ok(Some((fp, text))) => Ok(format!(
                r#"{{"ok":true,"received":true,"peer_fp":"{}","text":"{}"}}"#,
                escape(&fp),
                escape(&text)
            )),
            Ok(None) => Ok(r#"{"ok":true,"received":false}"#.to_string()),
            Err(e) => Err(e),
        }
    });
    match result {
        Ok(Ok(j)) => ok_json(j),
        Ok(Err(e)) => err(&e),
        Err(_) => err("Rust panic"),
    }
}

#[no_mangle]
pub extern "C" fn nexus_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe {
            let _ = CString::from_raw(ptr);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ffi_create_load_wrong_pw() {
        let dir = std::env::temp_dir().join(format!(
            "nexus-ffi-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let d = CString::new(dir.to_str().unwrap()).unwrap();
        let pw = CString::new("TestPassword12345").unwrap();
        let r1 = nexus_ensure_identity(d.as_ptr(), pw.as_ptr());
        let s1 = unsafe { CStr::from_ptr(r1) }.to_str().unwrap().to_string();
        nexus_free_string(r1);
        assert!(s1.contains(r#""ok":true"#));
        let wrong = CString::new("WrongPassword12345").unwrap();
        let r2 = nexus_ensure_identity(d.as_ptr(), wrong.as_ptr());
        let s2 = unsafe { CStr::from_ptr(r2) }.to_str().unwrap().to_string();
        nexus_free_string(r2);
        assert!(s2.contains(r#""ok":false"#));
        std::fs::remove_dir_all(&dir).ok();
    }
}

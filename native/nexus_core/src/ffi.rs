//! C FFI exports for Flutter (via dart:ffi).
//! All functions return UTF-8 JSON strings allocated by Rust.
//! Caller MUST free with `nexus_free_string`.

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::panic::catch_unwind;
use std::path::Path;

const IDENTITY_FILE: &str = "identity.enc";

fn error_json(msg: &str) -> *mut c_char {
    let escaped = msg.replace('\\', "\\\\").replace('"', "\\\"");
    let json = format!(r#"{{"ok":false,"error":"{}"}}"#, escaped);
    CString::new(json).unwrap_or_else(|_| CString::new(r#"{"ok":false,"error":"encoding"}"#).unwrap()).into_raw()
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
            .map_err(|_| "invalid utf8 in dir".to_string())?;
        let password = unsafe { CStr::from_ptr(password_c) }
            .to_str()
            .map_err(|_| "invalid utf8 in password".to_string())?;

        if password.len() < 12 {
            return Err("كلمة المرور قصيرة جدًا (12 حرفًا على الأقل)".into());
        }

        let path = Path::new(dir_str).join(IDENTITY_FILE);

        let (identity, created) = if path.exists() {
            let id = crate::storage::load_identity(&path, password)
                .map_err(|e| format!("فشل الفتح (كلمة مرور خاطئة؟): {:?}", e))?;
            (id, false)
        } else {
            let id = crate::Identity::generate();
            crate::storage::save_identity(&id, &path, password)
                .map_err(|e| format!("فشل الحفظ: {:?}", e))?;
            (id, true)
        };

        let pub_id = identity.public_identity();
        let fp = pub_id.fingerprint_hex();
        let pk_hex: String = pub_id.public_key().iter().map(|b| format!("{:02x}", b)).collect();

        Ok(format!(
            r#"{{"ok":true,"created":{},"fingerprint_hex":"{}","public_key_hex":"{}"}}"#,
            created, fp, pk_hex
        ))
    });

    match result {
        Ok(Ok(json)) => CString::new(json).unwrap().into_raw(),
        Ok(Err(e)) => error_json(&e),
        Err(_) => error_json("Rust panic (invalid state)"),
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
    fn ffi_creates_then_loads_then_rejects_wrong_password() {
        let dir = std::env::temp_dir().join(format!(
            "nexus-ffi-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let dir_c = CString::new(dir.to_str().unwrap()).unwrap();
        let pw_c = CString::new("TestPassword12345").unwrap();

        // First call: creates new identity
        let r1 = nexus_ensure_identity(dir_c.as_ptr(), pw_c.as_ptr());
        let s1 = unsafe { CStr::from_ptr(r1) }.to_str().unwrap().to_string();
        nexus_free_string(r1);
        assert!(s1.contains(r#""ok":true"#), "s1={}", s1);
        assert!(s1.contains(r#""created":true"#), "s1={}", s1);

        // Second call: loads existing
        let r2 = nexus_ensure_identity(dir_c.as_ptr(), pw_c.as_ptr());
        let s2 = unsafe { CStr::from_ptr(r2) }.to_str().unwrap().to_string();
        nexus_free_string(r2);
        assert!(s2.contains(r#""ok":true"#), "s2={}", s2);
        assert!(s2.contains(r#""created":false"#), "s2={}", s2);

        // Third call: wrong password
        let wrong_c = CString::new("WrongPassword12345").unwrap();
        let r3 = nexus_ensure_identity(dir_c.as_ptr(), wrong_c.as_ptr());
        let s3 = unsafe { CStr::from_ptr(r3) }.to_str().unwrap().to_string();
        nexus_free_string(r3);
        assert!(s3.contains(r#""ok":false"#), "s3={}", s3);

        // Fourth call: weak password
        let weak_c = CString::new("short").unwrap();
        let r4 = nexus_ensure_identity(dir_c.as_ptr(), weak_c.as_ptr());
        let s4 = unsafe { CStr::from_ptr(r4) }.to_str().unwrap().to_string();
        nexus_free_string(r4);
        assert!(s4.contains(r#""ok":false"#), "s4={}", s4);

        std::fs::remove_dir_all(&dir).ok();
    }
}

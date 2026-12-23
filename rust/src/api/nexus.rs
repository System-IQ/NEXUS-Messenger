//! NEXUS Core API — Phase 1.
//!
//! Proves Rust <-> Flutter FFI works on real Android devices.

/// Returns the library version.
#[flutter_rust_bridge::frb(sync)]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// Greets a name. Used as the Phase 1 FFI smoke test.
#[flutter_rust_bridge::frb(sync)]
pub fn greet(name: String) -> String {
    format!("Hello, {name}, from nexus_core v{}", version())
}

/// Initializes Rust-side utilities. Called once by RustLib.init().
#[flutter_rust_bridge::frb(init)]
pub fn init_app() {
    flutter_rust_bridge::setup_default_user_utils();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_is_set() {
        assert!(!version().is_empty());
    }

    #[test]
    fn greet_formats_correctly() {
        let result = greet("NEXUS".to_string());
        assert!(result.starts_with("Hello, NEXUS"));
        assert!(result.contains("nexus_core"));
    }
}

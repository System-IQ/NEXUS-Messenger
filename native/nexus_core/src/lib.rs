//! NEXUS Core — Phase 0
//!
//! Minimal crate that proves the Rust toolchain works.
//! FFI is added in Phase 1.

/// Returns the library version.
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Greets a name. Used as a smoke test for FFI in Phase 1.
pub fn greet(name: &str) -> String {
    format!("Hello, {name}, from nexus_core v{}", version())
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
        let result = greet("NEXUS");
        assert!(result.starts_with("Hello, NEXUS"));
        assert!(result.contains("nexus_core"));
    }
}

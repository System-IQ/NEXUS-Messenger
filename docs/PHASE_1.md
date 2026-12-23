# Phase 1 — FFI Proof

## Goal
Prove Rust code runs inside a real Android APK via flutter_rust_bridge 2.x.

## Gate (must all pass before Phase 2)

- [ ] CI workflow green (rust + flutter)
- [ ] Android Build green
- [ ] APK installs on real device
- [ ] Button "Test Rust FFI" exists
- [ ] Tapping it displays: "Hello, NEXUS, from nexus_core v0.1.0"
- [ ] No crash

## Not in Phase 1
No identity, no network, no DB, no encryption.

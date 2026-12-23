//! NEXUS Core — Phase 1
//!
//! FFI entry point for Flutter via flutter_rust_bridge 2.x.

pub mod api;

#[allow(
    clippy::all,
    clippy::pedantic,
    clippy::nursery,
    clippy::restriction,
    warnings
)]
pub mod frb_generated;

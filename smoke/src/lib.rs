//! The checks the native smoke binaries and tests run on the compiled amalgamation.

#[expect(
    clippy::redundant_pub_crate,
    reason = "Restricted FFI visibility keeps the C API out of the public surface"
)]
mod ffi;

pub mod exchange;

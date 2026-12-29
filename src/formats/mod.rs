//! Format-specific readers and writers.
//!
//! Each format lives in its own module:
//! - [`deb`]: `.deb` archive reader, control parser, metadata translation,
//!   and `.deb` writer.
//! - [`arch`]: Arch `.pkg.tar.zst` reader, metadata translation, and writer.
//! - [`rpm`]: `.rpm` reader, metadata translation, and writer.

pub mod arch;
pub mod deb;
pub mod rpm;

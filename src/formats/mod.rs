//! Format-specific readers and writers.
//!
//! Each format lives in its own module:
//! - [`deb`]: `.deb` archive reader, control parser, metadata translation,
//!   and (Milestone 2) the `.deb` writer.
//! - [`arch`]: Arch `.pkg.tar.zst` writer and (Milestone 2) reader.

pub mod arch;
pub mod deb;

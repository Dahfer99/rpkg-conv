//! RPM format reader, metadata translation, and nFPM writer.
//!
//! Milestone 3 covers scriptless `.rpm` packages only:
//! - [`reader`] queries metadata with `rpm -qp --json` and extracts the
//!   payload with `rpm2cpio`;
//! - [`translate`] converts RPM metadata into the shared IR;
//! - [`writer`] builds an `.rpm` from the IR + rootfs via `nfpm`.

pub mod reader;
pub mod translate;
pub mod writer;

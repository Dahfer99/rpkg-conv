//! Arch Linux `.pkg.tar.zst` format support.
//!
//! - [`reader`]: read the `.pkg.tar.*` container and parse `.PKGINFO`.
//! - [`translate`]: normalize Arch metadata into the shared [`crate::ir::PackageIR`].
//! - [`writer`]: build an Arch package from the IR + rootfs via nFPM.

pub mod reader;
pub mod translate;
pub mod writer;

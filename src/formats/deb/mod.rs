//! Debian `.deb` format support.
//!
//! - [`archive`]: read the outer `ar` container and decompress control/data tar members.
//! - [`control`]: parse the `DEBIAN/control` deb822 metadata and extract maintainer scripts.
//! - [`translate`]: normalize Debian metadata into the shared [`crate::ir::PackageIR`].
//!
//! A Debian package writer will be added here for the Arch -> deb milestone.

pub mod archive;
pub mod control;
pub mod translate;

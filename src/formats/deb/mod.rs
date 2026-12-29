//! Debian `.deb` format support.
//!
//! - [`archive`]: read the outer `ar` container and decompress control/data tar members.
//! - [`control`]: parse the `DEBIAN/control` deb822 metadata and extract maintainer scripts.
//! - [`translate`]: normalize Debian metadata into the shared [`crate::ir::PackageIR`].
//! - [`writer`]: build a `.deb` from the IR + rootfs (control/data tar + ar).

pub mod archive;
pub mod control;
pub mod translate;
pub mod writer;

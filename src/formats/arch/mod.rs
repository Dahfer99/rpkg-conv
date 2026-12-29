//! Arch Linux `.pkg.tar.zst` format support.
//!
//! - [`writer`]: build an Arch package from the IR + rootfs via nFPM.
//!
//! An Arch package reader (`.PKGINFO` + payload extraction) will be added here
//! for the Arch -> deb milestone.

pub mod writer;

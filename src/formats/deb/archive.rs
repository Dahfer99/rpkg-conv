//! Reader for the `.deb` container format.
//!
//! A `.deb` file is an `ar` archive containing three members:
//! - `debian-binary`: the format version (currently always `2.0\n`)
//! - `control.tar.*`: package metadata and maintainer scripts
//! - `data.tar.*`: the actual files that get installed
//!
//! This module only unwraps that container and decompresses the two tarballs.
//! Parsing the `control` file is done in a later step.
#![allow(dead_code)] // Wired into the conversion pipeline in upcoming steps.

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use anyhow::{Context, Result, bail};
use flate2::read::GzDecoder;
use xz2::read::XzDecoder;

/// Expected content of the `debian-binary` member.
const DEB_FORMAT_VERSION: &str = "2.0";

/// The uncompressed contents of a `.deb` archive.
#[derive(Debug)]
pub struct DebPackage {
    /// Version declared in `debian-binary`, e.g. `2.0`.
    pub format_version: String,
    /// Uncompressed bytes of the `control.tar.*` tarball.
    pub control_tar: Vec<u8>,
    /// Uncompressed bytes of the `data.tar.*` tarball.
    pub data_tar: Vec<u8>,
}

/// Opens a `.deb` file from disk and reads it with [`read_deb_from`].
pub fn read_deb(path: &Path) -> Result<DebPackage> {
    let file = File::open(path)
        .with_context(|| format!("failed to open input package {}", path.display()))?;
    read_deb_from(BufReader::new(file))
        .with_context(|| format!("failed to read .deb archive {}", path.display()))
}

/// Reads a `.deb` archive from any reader.
///
/// The input is an `ar` archive. Each member is inspected by name; unknown
/// members are ignored so future `.deb` extensions do not break us.
pub fn read_deb_from<R: Read>(reader: R) -> Result<DebPackage> {
    let mut archive = ar::Archive::new(reader);

    let mut format_version: Option<String> = None;
    let mut control_tar: Option<Vec<u8>> = None;
    let mut data_tar: Option<Vec<u8>> = None;

    // Walk through every member of the outer `ar` archive.
    while let Some(entry_result) = archive.next_entry() {
        let mut entry = entry_result.context("failed to read `ar` member header")?;

        // The `ar` crate already trims padding and a trailing `/`; trim again
        // defensively because some producers add one.
        let name = String::from_utf8_lossy(entry.header().identifier())
            .trim_end_matches('/')
            .to_string();

        let mut raw = Vec::new();
        entry
            .read_to_end(&mut raw)
            .with_context(|| format!("failed to read `ar` member {name:?}"))?;

        if name == "debian-binary" {
            // This member contains the text "2.0\n" (or a newer version).
            let version = String::from_utf8(raw)
                .context("`debian-binary` member is not valid UTF-8")?
                .trim()
                .to_string();
            if version != DEB_FORMAT_VERSION {
                bail!(
                    "unsupported .deb format version {version:?} (only \"{DEB_FORMAT_VERSION}\" is supported)"
                );
            }
            format_version = Some(version);
        } else if is_control_tar(&name) {
            // Metadata tarball; keep the *decompressed* tar bytes.
            control_tar = Some(
                decompress_tar(&name, &raw)
                    .with_context(|| format!("failed to unpack member {name:?}"))?,
            );
        } else if is_data_tar(&name) {
            // Payload tarball; keep the *decompressed* tar bytes.
            data_tar = Some(
                decompress_tar(&name, &raw)
                    .with_context(|| format!("failed to unpack member {name:?}"))?,
            );
        }
        // Any other member is ignored for now.
    }

    let format_version =
        format_version.context("missing `debian-binary` member in .deb archive")?;
    let control_tar = control_tar.context("missing `control.tar.*` member in .deb archive")?;
    let data_tar = data_tar.context("missing `data.tar.*` member in .deb archive")?;

    Ok(DebPackage {
        format_version,
        control_tar,
        data_tar,
    })
}

/// Checks whether a member name is `control.tar` or `control.tar.<ext>`.
fn is_control_tar(name: &str) -> bool {
    name == "control.tar" || name.starts_with("control.tar.")
}

/// Checks whether a member name is `data.tar` or `data.tar.<ext>`.
fn is_data_tar(name: &str) -> bool {
    name == "data.tar" || name.starts_with("data.tar.")
}

/// Decompresses a `.tar.*` member into plain tar bytes.
///
/// We detect the compression format from the leading bytes ("magic") rather
/// than trusting only the filename extension. An uncompressed member simply
/// ends in `.tar`.
fn decompress_tar(member_name: &str, compressed: &[u8]) -> Result<Vec<u8>> {
    if compressed.starts_with(&[0x1f, 0x8b]) {
        // gzip magic bytes: 1f 8b
        let mut out = Vec::new();
        GzDecoder::new(compressed)
            .read_to_end(&mut out)
            .with_context(|| format!("gzip decompression failed for {member_name:?}"))?;
        Ok(out)
    } else if compressed.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0x00]) {
        // xz magic bytes: fd 37 7a 58 5a 00
        let mut out = Vec::new();
        XzDecoder::new(compressed)
            .read_to_end(&mut out)
            .with_context(|| format!("xz decompression failed for {member_name:?}"))?;
        Ok(out)
    } else if compressed.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        // zstd magic bytes: 28 b5 2f fd
        zstd::stream::decode_all(compressed)
            .with_context(|| format!("zstd decompression failed for {member_name:?}"))
    } else if member_name.ends_with(".tar") {
        // Already an uncompressed tar archive.
        Ok(compressed.to_vec())
    } else {
        bail!(
            "member {member_name:?} uses an unsupported compression \
             (supported: gzip, xz, zstd, or uncompressed .tar)"
        )
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    /// Builds a synthetic `.deb` archive in memory for tests.
    fn build_deb(
        control_member: &str,
        control_data: &[u8],
        data_member: &str,
        data_data: &[u8],
    ) -> Vec<u8> {
        let mut builder = ar::Builder::new(Vec::new());

        // `debian-binary` is always the plain text "2.0\n".
        append_member(&mut builder, "debian-binary", b"2.0\n");
        append_member(&mut builder, control_member, control_data);
        append_member(&mut builder, data_member, data_data);

        builder.into_inner().unwrap()
    }

    /// Appends one `ar` member with a correctly sized header.
    fn append_member(builder: &mut ar::Builder<Vec<u8>>, name: &str, data: &[u8]) {
        let header = ar::Header::new(name.as_bytes().to_vec(), data.len() as u64);
        builder.append(&header, data).unwrap();
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    fn xz(data: &[u8]) -> Vec<u8> {
        let mut encoder = xz2::write::XzEncoder::new(Vec::new(), 6);
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    fn zstd(data: &[u8]) -> Vec<u8> {
        zstd::stream::encode_all(data, 3).unwrap()
    }

    #[test]
    fn reads_gzip_compressed_deb() {
        let raw = build_deb(
            "control.tar.gz",
            &gzip(b"fake control tar"),
            "data.tar.gz",
            &gzip(b"fake data tar"),
        );

        let package = read_deb_from(raw.as_slice()).unwrap();
        assert_eq!(package.format_version, "2.0");
        assert_eq!(package.control_tar, b"fake control tar");
        assert_eq!(package.data_tar, b"fake data tar");
    }

    #[test]
    fn reads_xz_and_zstd_members() {
        // Different members may even use different compressors.
        let raw = build_deb(
            "control.tar.xz",
            &xz(b"xz control tar"),
            "data.tar.zst",
            &zstd(b"zstd data tar"),
        );

        let package = read_deb_from(raw.as_slice()).unwrap();
        assert_eq!(package.control_tar, b"xz control tar");
        assert_eq!(package.data_tar, b"zstd data tar");
    }

    #[test]
    fn reads_uncompressed_tar_member() {
        let raw = build_deb(
            "control.tar",
            b"plain control tar",
            "data.tar",
            b"plain data tar",
        );

        let package = read_deb_from(raw.as_slice()).unwrap();
        assert_eq!(package.control_tar, b"plain control tar");
        assert_eq!(package.data_tar, b"plain data tar");
    }

    #[test]
    fn rejects_unknown_deb_format_version() {
        let mut builder = ar::Builder::new(Vec::new());
        append_member(&mut builder, "debian-binary", b"3.0\n");
        append_member(&mut builder, "control.tar", b"control");
        append_member(&mut builder, "data.tar", b"data");
        let raw = builder.into_inner().unwrap();

        let err = read_deb_from(raw.as_slice()).unwrap_err().to_string();
        assert!(err.contains("unsupported .deb format version"), "{err}");
    }

    #[test]
    fn rejects_missing_data_member() {
        let mut builder = ar::Builder::new(Vec::new());
        append_member(&mut builder, "debian-binary", b"2.0\n");
        append_member(&mut builder, "control.tar", b"control");
        let raw = builder.into_inner().unwrap();

        let err = read_deb_from(raw.as_slice()).unwrap_err().to_string();
        assert!(err.contains("missing `data.tar.*`"), "{err}");
    }

    #[test]
    fn rejects_unsupported_compression() {
        let raw = build_deb(
            "control.tar.bz2",
            b"not actually bzip2",
            "data.tar.gz",
            &gzip(b"data"),
        );

        let err = format!("{:#}", read_deb_from(raw.as_slice()).unwrap_err());
        assert!(err.contains("unsupported compression"), "{err}");
    }
}

//! Reader for Arch Linux packages (`.pkg.tar.zst`, also `.xz`/`.gz`/plain tar).
//!
//! An Arch package is a tar archive (usually zstd-compressed) containing:
//! - `.PKGINFO`: metadata in `key = value` lines (required)
//! - `.MTREE`, `.BUILDINFO`, `.CHANGELOG`: optional metadata (ignored here)
//! - `.INSTALL`: optional maintainer script (extracted as UTF-8 text; never
//!   executed during conversion)
//! - the package payload at the archive root
//!
//! The payload tar bytes are kept uncompressed for safe rootfs extraction,
//! which skips the metadata entries. `.PKGINFO` is parsed into
//! [`ArchPkginfo`] for translation into the shared IR.
#![allow(dead_code)] // Wired into the conversion pipeline in upcoming steps.

use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, bail};
use flate2::read::GzDecoder;
use xz2::read::XzDecoder;

/// Package metadata parsed from `.PKGINFO`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ArchPkginfo {
    /// Package name (required), e.g. `hello`.
    pub pkgname: String,
    /// Arch version (required), e.g. `1:2.3.4-5`.
    pub pkgver: String,
    /// Architecture (required), e.g. `x86_64` or `any`.
    pub arch: String,
    /// One-line package description.
    pub pkgdesc: Option<String>,
    /// Upstream project URL.
    pub url: Option<String>,
    /// Packager name and email.
    pub packager: Option<String>,
    /// Licenses (Arch-only metadata).
    pub licenses: Vec<String>,
    /// Runtime dependencies (`depend = ...`).
    pub depends: Vec<String>,
    /// Package conflicts (`conflict = ...`).
    pub conflicts: Vec<String>,
    /// Virtual capabilities provided (`provides = ...`).
    pub provides: Vec<String>,
    /// Packages this package replaces (`replaces = ...`).
    pub replaces: Vec<String>,
    /// Optional dependencies (`optdepend = ...`).
    pub optdepends: Vec<String>,
    /// Build-time dependencies (`makedepend = ...`).
    pub makedepends: Vec<String>,
    /// Build/test dependencies (`checkdepend = ...`).
    pub checkdepends: Vec<String>,
    /// Files marked as configuration (`backup = ...`).
    pub backup: Vec<String>,
}

/// Decompressed Arch package container contents.
#[derive(Debug)]
pub struct ArchPackage {
    /// Parsed `.PKGINFO` metadata.
    pub pkginfo: ArchPkginfo,
    /// Optional raw UTF-8 contents of `.INSTALL` (never executed during conversion).
    pub install_script: Option<String>,
    /// Uncompressed tar bytes of the whole package (metadata included; the
    /// rootfs unpacker skips the metadata entries).
    pub payload_tar: Vec<u8>,
}

/// Opens an Arch package from disk and reads it with [`read_arch_from`].
pub fn read_arch_package(path: &Path) -> Result<ArchPackage> {
    let raw = std::fs::read(path)
        .with_context(|| format!("failed to open input package {}", path.display()))?;
    read_arch_from(&raw).with_context(|| format!("failed to read Arch package {}", path.display()))
}

/// Reads an Arch package from raw file bytes.
pub fn read_arch_from(raw: &[u8]) -> Result<ArchPackage> {
    let tar_bytes = decompress_package_tar(raw)?;

    let mut pkginfo_text: Option<String> = None;
    let mut install_script: Option<String> = None;

    {
        let mut archive = tar::Archive::new(tar_bytes.as_slice());
        for entry_result in archive
            .entries()
            .context("failed to read entries of Arch package tarball")?
        {
            let mut entry = entry_result.context("failed to read an Arch package tarball entry")?;
            let path = entry
                .path()
                .context("Arch package tarball entry has an invalid path")?
                .into_owned();
            let name = normalize_entry_path(&path);

            match name.as_str() {
                ".PKGINFO" => {
                    if !entry.header().entry_type().is_file() {
                        bail!("Arch `.PKGINFO` entry is not a regular file");
                    }
                    let mut text = String::new();
                    entry
                        .read_to_string(&mut text)
                        .context("Arch `.PKGINFO` file is not valid UTF-8")?;
                    if pkginfo_text.replace(text).is_some() {
                        bail!("Arch package contains duplicate `.PKGINFO` entries");
                    }
                }
                ".INSTALL" => {
                    if !entry.header().entry_type().is_file() {
                        bail!("Arch `.INSTALL` entry is not a regular file");
                    }
                    let mut text = String::new();
                    entry
                        .read_to_string(&mut text)
                        .context("Arch `.INSTALL` file is not valid UTF-8")?;
                    if install_script.replace(text).is_some() {
                        bail!("Arch package contains duplicate `.INSTALL` entries");
                    }
                }
                // Other package metadata and payload entries are handled later
                // (or ignored).
                _ => {}
            }
        }
    }

    let pkginfo_text = pkginfo_text.context("Arch package has no `.PKGINFO` entry")?;
    let pkginfo = parse_pkginfo(&pkginfo_text)?;

    Ok(ArchPackage {
        pkginfo,
        install_script,
        payload_tar: tar_bytes,
    })
}

/// Decompresses a raw Arch package into plain tar bytes.
fn decompress_package_tar(raw: &[u8]) -> Result<Vec<u8>> {
    if raw.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        // zstd magic: 28 b5 2f fd
        zstd::stream::decode_all(raw).context("zstd decompression of Arch package failed")
    } else if raw.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0x00]) {
        // xz magic: fd 37 7a 58 5a 00
        let mut out = Vec::new();
        XzDecoder::new(raw)
            .read_to_end(&mut out)
            .context("xz decompression of Arch package failed")?;
        Ok(out)
    } else if raw.starts_with(&[0x1f, 0x8b]) {
        // gzip magic: 1f 8b
        let mut out = Vec::new();
        GzDecoder::new(raw)
            .read_to_end(&mut out)
            .context("gzip decompression of Arch package failed")?;
        Ok(out)
    } else if looks_like_tar(raw) {
        // Uncompressed `.pkg.tar`.
        Ok(raw.to_vec())
    } else {
        bail!(
            "unsupported Arch package compression (supported: zstd, xz, gzip, or uncompressed tar)"
        )
    }
}

/// Checks the `ustar` magic at byte offset 257 of a tar header.
fn looks_like_tar(bytes: &[u8]) -> bool {
    bytes.len() >= 262 && &bytes[257..262] == b"ustar"
}

/// Normalizes a tar entry path by stripping a leading `./` or `/`.
fn normalize_entry_path(path: &Path) -> String {
    let text = path.to_string_lossy();
    text.trim_start_matches("./")
        .trim_start_matches('/')
        .to_string()
}

/// Parses the `key = value` lines of a `.PKGINFO` file.
pub fn parse_pkginfo(text: &str) -> Result<ArchPkginfo> {
    let mut info = ArchPkginfo::default();

    for (index, raw_line) in text.lines().enumerate() {
        let line_number = index + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let Some((key, value)) = line.split_once('=') else {
            bail!("invalid .PKGINFO line {line_number}: missing '=' in {raw_line:?}");
        };
        let key = key.trim();
        let value = value.trim();
        if key.is_empty() {
            bail!("invalid .PKGINFO line {line_number}: empty key");
        }

        match key {
            "pkgname" => set_required_once(&mut info.pkgname, key, value, line_number)?,
            "pkgver" => set_required_once(&mut info.pkgver, key, value, line_number)?,
            "arch" => set_required_once(&mut info.arch, key, value, line_number)?,
            "pkgdesc" => set_optional_once(&mut info.pkgdesc, key, value, line_number)?,
            "url" => set_optional_once(&mut info.url, key, value, line_number)?,
            "packager" => set_optional_once(&mut info.packager, key, value, line_number)?,
            "license" => info
                .licenses
                .push(non_empty_value(key, value, line_number)?),
            "depend" => info.depends.push(non_empty_value(key, value, line_number)?),
            "conflict" => info
                .conflicts
                .push(non_empty_value(key, value, line_number)?),
            "provides" => info
                .provides
                .push(non_empty_value(key, value, line_number)?),
            "replaces" => info
                .replaces
                .push(non_empty_value(key, value, line_number)?),
            "optdepend" => info
                .optdepends
                .push(non_empty_value(key, value, line_number)?),
            "makedepend" => info
                .makedepends
                .push(non_empty_value(key, value, line_number)?),
            "checkdepend" => info
                .checkdepends
                .push(non_empty_value(key, value, line_number)?),
            "backup" => info.backup.push(non_empty_value(key, value, line_number)?),
            // Unknown metadata keys (pkgbase, builddate, size, xdata, ...)
            // are ignored so newer Arch packages still convert.
            _ => {}
        }
    }

    let mut missing = Vec::new();
    if info.pkgname.is_empty() {
        missing.push("pkgname");
    }
    if info.pkgver.is_empty() {
        missing.push("pkgver");
    }
    if info.arch.is_empty() {
        missing.push("arch");
    }
    if !missing.is_empty() {
        bail!(
            ".PKGINFO is missing required field(s): {}",
            missing.join(", ")
        );
    }

    Ok(info)
}

fn non_empty_value(key: &str, value: &str, line_number: usize) -> Result<String> {
    if value.is_empty() {
        bail!("invalid .PKGINFO line {line_number}: empty value for `{key}`");
    }
    Ok(value.to_string())
}

fn set_required_once(slot: &mut String, key: &str, value: &str, line_number: usize) -> Result<()> {
    if value.is_empty() {
        bail!("invalid .PKGINFO line {line_number}: empty value for `{key}`");
    }
    if !slot.is_empty() {
        bail!("duplicate `{key}` in .PKGINFO");
    }
    *slot = value.to_string();
    Ok(())
}

fn set_optional_once(
    slot: &mut Option<String>,
    key: &str,
    value: &str,
    line_number: usize,
) -> Result<()> {
    if value.is_empty() {
        bail!("invalid .PKGINFO line {line_number}: empty value for `{key}`");
    }
    if slot.replace(value.to_string()).is_some() {
        bail!("duplicate `{key}` in .PKGINFO");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn append_file(builder: &mut tar::Builder<Vec<u8>>, path: &str, data: &[u8]) {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_mtime(1_234_567_890);
        header.set_entry_type(tar::EntryType::Regular);
        header.set_uid(0);
        header.set_gid(0);
        header.set_cksum();
        builder.append_data(&mut header, path, data).unwrap();
    }

    fn build_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (path, data) in entries {
            append_file(&mut builder, path, data);
        }
        builder.into_inner().unwrap()
    }

    fn zstd(data: &[u8]) -> Vec<u8> {
        zstd::stream::encode_all(data, 3).unwrap()
    }

    fn xz(data: &[u8]) -> Vec<u8> {
        let mut encoder = xz2::write::XzEncoder::new(Vec::new(), 6);
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    const SAMPLE_PKGINFO: &str = "\
pkgname = hello
pkgver = 1:2.3.4-5
arch = x86_64
pkgdesc = Greeting program
url = https://example.com/hello
packager = Ada Lovelace <ada@example.com>
license = MIT
depend = glibc>=2.34
depend = zlib
provides = hello-virtual=2.3.4
conflict = old-hello
replaces = old-hello
optdepend = python: for scripting
makedepend = rust
checkdepend = cargo
backup = etc/hello.conf
# trailing comment
";

    #[test]
    fn reads_zstd_package_and_parses_pkginfo() {
        let tar = build_tar(&[
            (".PKGINFO", SAMPLE_PKGINFO.as_bytes()),
            (".MTREE", b"mtree data"),
            ("usr/bin/hello", b"hello\n"),
        ]);
        let raw = zstd(&tar);
        let package = read_arch_from(&raw).unwrap();
        let info = package.pkginfo;

        assert_eq!(info.pkgname, "hello");
        assert_eq!(info.pkgver, "1:2.3.4-5");
        assert_eq!(info.arch, "x86_64");
        assert_eq!(info.pkgdesc.as_deref(), Some("Greeting program"));
        assert_eq!(info.url.as_deref(), Some("https://example.com/hello"));
        assert_eq!(
            info.packager.as_deref(),
            Some("Ada Lovelace <ada@example.com>")
        );
        assert_eq!(info.licenses, vec!["MIT"]);
        assert_eq!(info.depends, vec!["glibc>=2.34", "zlib"]);
        assert_eq!(info.provides, vec!["hello-virtual=2.3.4"]);
        assert_eq!(info.conflicts, vec!["old-hello"]);
        assert_eq!(info.replaces, vec!["old-hello"]);
        assert_eq!(info.optdepends, vec!["python: for scripting"]);
        assert_eq!(info.makedepends, vec!["rust"]);
        assert_eq!(info.checkdepends, vec!["cargo"]);
        assert_eq!(info.backup, vec!["etc/hello.conf"]);
        assert_eq!(package.payload_tar, tar);
    }

    #[test]
    fn reads_xz_gzip_and_plain_tar_packages() {
        let tar = build_tar(&[
            (
                "./.PKGINFO",
                b"pkgname = hello\npkgver = 1.0-1\narch = any\n",
            ),
            ("usr/bin/hello", b"hi"),
        ]);

        for raw in [xz(&tar), gzip(&tar), tar.clone()] {
            let package = read_arch_from(&raw).unwrap();
            assert_eq!(package.pkginfo.pkgname, "hello");
            assert_eq!(package.pkginfo.arch, "any");
        }
    }

    #[test]
    fn rejects_missing_or_duplicate_pkginfo() {
        let tar = build_tar(&[("usr/bin/hello", b"hi")]);
        let err = read_arch_from(&zstd(&tar)).unwrap_err().to_string();
        assert!(err.contains("no `.PKGINFO`"), "{err}");

        let tar = build_tar(&[
            (".PKGINFO", b"pkgname = a\npkgver = 1-1\narch = any\n"),
            (".PKGINFO", b"pkgname = b\npkgver = 1-1\narch = any\n"),
        ]);
        let err = read_arch_from(&zstd(&tar)).unwrap_err().to_string();
        assert!(err.contains("duplicate `.PKGINFO`"), "{err}");
    }

    #[test]
    fn extracts_install_script_and_rejects_duplicates() {
        let script = "post_install() { echo hi; }\n";
        let tar = build_tar(&[
            (".PKGINFO", b"pkgname = hello\npkgver = 1.0-1\narch = any\n"),
            (".INSTALL", script.as_bytes()),
        ]);
        let package = read_arch_from(&zstd(&tar)).unwrap();
        assert_eq!(package.install_script.as_deref(), Some(script));

        let dup_tar = build_tar(&[
            (".PKGINFO", b"pkgname = hello\npkgver = 1.0-1\narch = any\n"),
            (".INSTALL", b"post_install() { echo a; }\n"),
            (".INSTALL", b"post_install() { echo b; }\n"),
        ]);
        let err = read_arch_from(&zstd(&dup_tar)).unwrap_err().to_string();
        assert!(err.contains("duplicate `.INSTALL`"), "{err}");
    }

    #[test]
    fn rejects_malformed_pkginfo() {
        assert!(
            parse_pkginfo("pkgname = hello\nnot a key value\n")
                .unwrap_err()
                .to_string()
                .contains("missing '='")
        );
        assert!(
            parse_pkginfo("pkgname = hello\npkgver = 1.0-1\n")
                .unwrap_err()
                .to_string()
                .contains("missing required field(s): arch")
        );
        assert!(
            parse_pkginfo("pkgname = hello\npkgname = again\npkgver = 1.0-1\narch = any\n")
                .unwrap_err()
                .to_string()
                .contains("duplicate `pkgname`")
        );
        assert!(
            parse_pkginfo("pkgname = hello\npkgver = 1.0-1\narch = any\ndepend = \n")
                .unwrap_err()
                .to_string()
                .contains("empty value for `depend`")
        );
    }

    #[test]
    fn rejects_unsupported_compression() {
        let err = read_arch_from(b"not a package").unwrap_err().to_string();
        assert!(
            err.contains("unsupported Arch package compression"),
            "{err}"
        );
    }
}

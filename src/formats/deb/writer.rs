//! Debian `.deb` package writer.
//!
//! Builds the package natively in Rust:
//! - `control.tar.gz`: deb822 `control` metadata (no maintainer scripts yet)
//! - `data.tar.gz`: package payload from the IR manifest + extracted rootfs
//! - outer `ar` container with `debian-binary`, `control.tar.gz`,
//!   `data.tar.gz` (in that order, as required by `.deb`)
//!
//! The writer never executes package scripts. Arch packages with `.INSTALL`
//! scripts are rejected by the Arch reader, and the writer refuses an IR with
//! lifecycle scripts instead of guessing a Debian maintainer-script mapping.
#![allow(dead_code)] // Some helpers are used by tests / future steps.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;

use anyhow::{Context, Result, bail};
use flate2::Compression;
use flate2::write::GzEncoder;

use crate::ir::{Dependency, DependencyGroup, PackageIR, Version, VersionOp};
use crate::rootfs::{EntryKind, ManifestEntry};

/// Builds a Debian `.deb` from the IR and extracted rootfs.
///
/// Returns notes about things that could not be represented faithfully and
/// should be added to the conversion report.
pub fn write_deb_package(ir: &PackageIR, rootfs: &Path, output: &Path) -> Result<Vec<String>> {
    let bytes = build_deb_bytes(ir, rootfs)?;
    fs::write(output, bytes)
        .with_context(|| format!("failed to write output package {}", output.display()))?;
    Ok(Vec::new())
}

/// Builds the full `.deb` archive in memory (separated for unit tests).
fn build_deb_bytes(ir: &PackageIR, rootfs: &Path) -> Result<Vec<u8>> {
    if !ir.scripts.is_empty() {
        bail!(
            "Debian writer does not support lifecycle scripts yet; \
             cannot translate the IR's maintainer scripts to .deb"
        );
    }

    let control = build_control_file(ir)?;
    let control_tar = build_control_tar(package_mtime(ir), &control)?;
    let data_tar = build_data_tar(ir, rootfs)?;

    let control_gz = gzip_bytes(&control_tar).context("failed to gzip control tarball")?;
    let data_gz = gzip_bytes(&data_tar).context("failed to gzip data tarball")?;

    let mut ar_builder = ar::Builder::new(Vec::new());
    append_ar_member(&mut ar_builder, "debian-binary", b"2.0\n")?;
    append_ar_member(&mut ar_builder, "control.tar.gz", &control_gz)?;
    append_ar_member(&mut ar_builder, "data.tar.gz", &data_gz)?;

    ar_builder
        .into_inner()
        .context("failed to finish .deb ar archive")
}

/// Builds the deb822 `control` file text from the IR.
fn build_control_file(ir: &PackageIR) -> Result<String> {
    let architecture = map_ir_architecture_to_deb(&ir.architecture).with_context(|| {
        format!(
            "cannot translate IR architecture {:?} to a Debian architecture",
            ir.architecture
        )
    })?;

    let mut out = String::new();
    push_field(&mut out, "Package", &ir.name)?;
    push_field(&mut out, "Version", &format_deb_version(&ir.version))?;
    push_field(&mut out, "Architecture", &architecture)?;
    if let Some(maintainer) = &ir.maintainer {
        push_field(&mut out, "Maintainer", maintainer)?;
    }

    let relation_fields: [(&str, &[DependencyGroup]); 8] = [
        ("Pre-Depends", &ir.relations.pre_depends),
        ("Depends", &ir.relations.depends),
        ("Recommends", &ir.relations.recommends),
        ("Suggests", &ir.relations.suggests),
        ("Conflicts", &ir.relations.conflicts),
        ("Breaks", &ir.relations.breaks),
        ("Provides", &ir.relations.provides),
        ("Replaces", &ir.relations.replaces),
    ];
    for (field_name, groups) in relation_fields {
        if groups.is_empty() {
            continue;
        }
        let value = format_relation_list(groups, field_name)?;
        push_field(&mut out, field_name, &value)?;
    }

    if let Some(section) = &ir.section {
        push_field(&mut out, "Section", section)?;
    }
    if let Some(priority) = &ir.priority {
        push_field(&mut out, "Priority", priority)?;
    }
    if let Some(homepage) = &ir.homepage {
        push_field(&mut out, "Homepage", homepage)?;
    }
    if let Some(description) = &ir.description {
        push_description(&mut out, description)?;
    }

    Ok(out)
}

/// Appends a single-line deb822 field, rejecting embedded newlines.
fn push_field(out: &mut String, name: &str, value: &str) -> Result<()> {
    if value.is_empty() {
        bail!("Debian control field `{name}` has an empty value");
    }
    if value.contains('\n') || value.contains('\r') {
        bail!("Debian control field `{name}` value contains a newline: {value:?}");
    }
    out.push_str(name);
    out.push_str(": ");
    out.push_str(value);
    out.push('\n');
    Ok(())
}

/// Appends a Debian `Description` field, converting extra lines to deb822
/// continuation lines (blank lines become ` .`).
fn push_description(out: &mut String, description: &str) -> Result<()> {
    let mut lines = description.lines();
    let summary = lines.next().unwrap_or("").trim();
    if summary.is_empty() {
        bail!("Debian Description has an empty summary line");
    }
    out.push_str("Description: ");
    out.push_str(summary);
    out.push('\n');

    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            out.push_str(" .\n");
        } else {
            out.push(' ');
            out.push_str(trimmed);
            out.push('\n');
        }
    }
    Ok(())
}

/// Maps the IR's canonical (Arch-style) architecture to a Debian architecture.
fn map_ir_architecture_to_deb(arch: &str) -> Result<String> {
    let mapped = match arch {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "i686" => "i386",
        "any" => "all",
        other => bail!(
            "unsupported architecture {other:?} for .deb target \
             (supported: x86_64, aarch64, i686, any)"
        ),
    };
    Ok(mapped.to_string())
}

/// Renders a [`Version`] in Debian `[epoch:]upstream[-revision]` form.
fn format_deb_version(version: &Version) -> String {
    let mut out = String::new();
    if let Some(epoch) = version.epoch {
        out.push_str(&epoch.to_string());
        out.push(':');
    }
    out.push_str(&version.upstream);
    if let Some(revision) = &version.revision {
        out.push('-');
        out.push_str(revision);
    }
    out
}

/// Formats a relationship field as comma-separated Debian dependency entries.
fn format_relation_list(groups: &[DependencyGroup], field_name: &str) -> Result<String> {
    let mut rendered = Vec::with_capacity(groups.len());
    for group in groups {
        rendered.push(format_relation_group(group, field_name)?);
    }
    Ok(rendered.join(", "))
}

/// Formats one group, joining alternatives with Debian's ` | ` syntax.
fn format_relation_group(group: &DependencyGroup, field_name: &str) -> Result<String> {
    if group.alternatives.is_empty() {
        bail!("{field_name} group has no alternatives");
    }
    let mut rendered = Vec::with_capacity(group.alternatives.len());
    for alternative in &group.alternatives {
        rendered.push(format_dependency(alternative, field_name)?);
    }
    Ok(rendered.join(" | "))
}

/// Formats one dependency as `name` or `name (op version)`.
fn format_dependency(dependency: &Dependency, field_name: &str) -> Result<String> {
    if dependency.name.is_empty() {
        bail!("{field_name} dependency has an empty package name");
    }
    let mut out = dependency.name.clone();
    if let Some(constraint) = &dependency.constraint {
        let op = match constraint.op {
            VersionOp::Lt => "<<",
            VersionOp::Le => "<=",
            VersionOp::Eq => "=",
            VersionOp::Ge => ">=",
            VersionOp::Gt => ">>",
        };
        out.push_str(" (");
        out.push_str(op);
        out.push(' ');
        out.push_str(&format_deb_version(&constraint.version));
        out.push(')');
    }
    Ok(out)
}

/// Timestamp used for generated control metadata (latest payload mtime).
fn package_mtime(ir: &PackageIR) -> u64 {
    ir.files.iter().map(|entry| entry.mtime).max().unwrap_or(0)
}

/// Builds `control.tar` containing only the `control` file.
fn build_control_tar(mtime: u64, control: &str) -> Result<Vec<u8>> {
    let mut builder = tar::Builder::new(Vec::new());
    let data = control.as_bytes();

    let mut header = tar::Header::new_gnu();
    header.set_size(data.len() as u64);
    header.set_mode(0o644);
    header.set_mtime(mtime);
    header.set_entry_type(tar::EntryType::Regular);
    header.set_uid(0);
    header.set_gid(0);
    header.set_username("root").context("failed to set owner")?;
    header
        .set_groupname("root")
        .context("failed to set group")?;
    header.set_cksum();

    builder
        .append_data(&mut header, "control", data)
        .context("failed to append `control` to control tarball")?;
    builder
        .into_inner()
        .context("failed to finish control tarball")
}

/// Builds `data.tar` from the manifest and extracted rootfs.
fn build_data_tar(ir: &PackageIR, rootfs: &Path) -> Result<Vec<u8>> {
    let mut builder = tar::Builder::new(Vec::new());
    for entry in &ir.files {
        append_manifest_entry(&mut builder, entry, rootfs)?;
    }
    builder
        .into_inner()
        .context("failed to finish data tarball")
}

/// Appends one manifest entry to `data.tar` with its original metadata.
fn append_manifest_entry(
    builder: &mut tar::Builder<Vec<u8>>,
    entry: &ManifestEntry,
    rootfs: &Path,
) -> Result<()> {
    let mut header = tar::Header::new_gnu();
    header.set_mode(entry.mode);
    header.set_uid(entry.uid as u64);
    header.set_gid(entry.gid as u64);
    header.set_mtime(entry.mtime);
    if let Some(owner) = entry.owner.as_deref().filter(|name| !name.is_empty()) {
        header
            .set_username(owner)
            .with_context(|| format!("invalid owner name {owner:?} for {}", entry.path))?;
    }
    if let Some(group) = entry.group.as_deref().filter(|name| !name.is_empty()) {
        header
            .set_groupname(group)
            .with_context(|| format!("invalid group name {group:?} for {}", entry.path))?;
    }

    match entry.kind {
        EntryKind::File => {
            let source_path = rootfs.join(&entry.path);
            let metadata = fs::symlink_metadata(&source_path)
                .with_context(|| format!("missing rootfs file {}", source_path.display()))?;
            if !metadata.is_file() {
                bail!(
                    "rootfs entry {} is not a regular file (manifest says file)",
                    source_path.display()
                );
            }
            header.set_size(metadata.len());
            header.set_entry_type(tar::EntryType::Regular);
            header.set_cksum();
            let mut file = File::open(&source_path)
                .with_context(|| format!("failed to open rootfs file {}", source_path.display()))?;
            builder
                .append_data(&mut header, &entry.path, &mut file)
                .with_context(|| format!("failed to append `{}` to data tarball", entry.path))?;
        }
        EntryKind::Directory => {
            let source_path = rootfs.join(&entry.path);
            let metadata = fs::symlink_metadata(&source_path)
                .with_context(|| format!("missing rootfs directory {}", source_path.display()))?;
            if !metadata.is_dir() {
                bail!(
                    "rootfs entry {} is not a directory (manifest says directory)",
                    source_path.display()
                );
            }
            header.set_size(0);
            header.set_entry_type(tar::EntryType::Directory);
            header.set_cksum();
            builder
                .append_data(&mut header, &entry.path, io::empty())
                .with_context(|| {
                    format!(
                        "failed to append directory `{}` to data tarball",
                        entry.path
                    )
                })?;
        }
        EntryKind::Symlink => {
            let target = entry
                .link_target
                .as_deref()
                .with_context(|| format!("symlink {} has no target", entry.path))?;
            header.set_size(0);
            header.set_entry_type(tar::EntryType::Symlink);
            header
                .set_link_name(target)
                .with_context(|| format!("invalid symlink target {target:?} for {}", entry.path))?;
            header.set_cksum();
            builder
                .append_data(&mut header, &entry.path, io::empty())
                .with_context(|| format!("failed to append symlink `{}`", entry.path))?;
        }
        EntryKind::Hardlink => {
            let target = entry
                .link_target
                .as_deref()
                .with_context(|| format!("hard link {} has no target", entry.path))?;
            header.set_size(0);
            header.set_entry_type(tar::EntryType::Link);
            header.set_link_name(target).with_context(|| {
                format!("invalid hard link target {target:?} for {}", entry.path)
            })?;
            header.set_cksum();
            builder
                .append_data(&mut header, &entry.path, io::empty())
                .with_context(|| format!("failed to append hard link `{}`", entry.path))?;
        }
    }

    Ok(())
}

/// Gzips bytes into a `.tar.gz` member.
fn gzip_bytes(data: &[u8]) -> Result<Vec<u8>> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(data)
        .context("failed to write gzip stream")?;
    encoder.finish().context("failed to finish gzip stream")
}

/// Appends one `ar` member to the outer `.deb` container.
fn append_ar_member(builder: &mut ar::Builder<Vec<u8>>, name: &str, data: &[u8]) -> Result<()> {
    let header = ar::Header::new(name.as_bytes().to_vec(), data.len() as u64);
    builder
        .append(&header, data)
        .with_context(|| format!("failed to append `{name}` to .deb ar archive"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::formats::deb::archive::read_deb_from;
    use crate::formats::deb::control::parse_control_tar;
    use crate::ir::{ConversionReport, PackageRelations, VersionConstraint};
    use crate::rootfs::unpack_data_tar;
    use std::os::unix::fs::{MetadataExt, symlink};

    fn sample_ir() -> PackageIR {
        PackageIR {
            source_format: "arch".to_string(),
            name: "hello".to_string(),
            version: Version {
                epoch: Some(1),
                upstream: "2.3.4".to_string(),
                revision: Some("5".to_string()),
                raw: "1:2.3.4-5".to_string(),
            },
            architecture: "x86_64".to_string(),
            description: Some("Greeting program\nA small self-contained test package.".to_string()),
            maintainer: Some("Ada Lovelace <ada@example.com>".to_string()),
            homepage: Some("https://example.com/hello".to_string()),
            section: Some("utils".to_string()),
            priority: Some("optional".to_string()),
            relations: PackageRelations {
                depends: vec![
                    DependencyGroup {
                        alternatives: vec![Dependency {
                            name: "libc6".to_string(),
                            source_name: "glibc".to_string(),
                            constraint: Some(VersionConstraint {
                                op: VersionOp::Ge,
                                version: Version {
                                    epoch: None,
                                    upstream: "2.34".to_string(),
                                    revision: None,
                                    raw: "2.34".to_string(),
                                },
                            }),
                        }],
                        raw: "glibc>=2.34".to_string(),
                    },
                    DependencyGroup {
                        alternatives: vec![
                            Dependency {
                                name: "libgtk-3-0".to_string(),
                                source_name: "gtk3".to_string(),
                                constraint: None,
                            },
                            Dependency {
                                name: "libgtk-4-1".to_string(),
                                source_name: "gtk4".to_string(),
                                constraint: None,
                            },
                        ],
                        raw: "gtk3 | gtk4".to_string(),
                    },
                ],
                suggests: vec![DependencyGroup {
                    alternatives: vec![Dependency {
                        name: "python3".to_string(),
                        source_name: "python".to_string(),
                        constraint: None,
                    }],
                    raw: "python".to_string(),
                }],
                provides: vec![DependencyGroup {
                    alternatives: vec![Dependency {
                        name: "hello-virtual".to_string(),
                        source_name: "hello-virtual".to_string(),
                        constraint: None,
                    }],
                    raw: "hello-virtual".to_string(),
                }],
                conflicts: vec![DependencyGroup {
                    alternatives: vec![Dependency {
                        name: "old-hello".to_string(),
                        source_name: "old-hello".to_string(),
                        constraint: None,
                    }],
                    raw: "old-hello".to_string(),
                }],
                replaces: vec![DependencyGroup {
                    alternatives: vec![Dependency {
                        name: "old-hello".to_string(),
                        source_name: "old-hello".to_string(),
                        constraint: None,
                    }],
                    raw: "old-hello".to_string(),
                }],
                ..PackageRelations::default()
            },
            scripts: Vec::new(),
            files: vec![
                ManifestEntry {
                    path: "usr/bin/hello".to_string(),
                    kind: EntryKind::File,
                    mode: 0o755,
                    uid: 0,
                    gid: 0,
                    owner: Some("root".to_string()),
                    group: Some("root".to_string()),
                    link_target: None,
                    size: 6,
                    mtime: 1_234_567_890,
                },
                ManifestEntry {
                    path: "usr/bin/hello-hard".to_string(),
                    kind: EntryKind::Hardlink,
                    mode: 0o755,
                    uid: 0,
                    gid: 0,
                    owner: Some("root".to_string()),
                    group: Some("root".to_string()),
                    link_target: Some("usr/bin/hello".to_string()),
                    size: 0,
                    mtime: 1_234_567_890,
                },
                ManifestEntry {
                    path: "usr/bin/hi".to_string(),
                    kind: EntryKind::Symlink,
                    mode: 0o777,
                    uid: 0,
                    gid: 0,
                    owner: Some("root".to_string()),
                    group: Some("root".to_string()),
                    link_target: Some("hello".to_string()),
                    size: 0,
                    mtime: 1_234_567_890,
                },
                ManifestEntry {
                    path: "usr/share/doc/hello".to_string(),
                    kind: EntryKind::Directory,
                    mode: 0o750,
                    uid: 0,
                    gid: 0,
                    owner: Some("root".to_string()),
                    group: Some("root".to_string()),
                    link_target: None,
                    size: 0,
                    mtime: 1_234_567_890,
                },
            ],
            report: ConversionReport::default(),
        }
    }

    fn write_sample_rootfs(rootfs: &Path, manifest: &[ManifestEntry]) {
        for entry in manifest {
            let path = rootfs.join(&entry.path);
            match entry.kind {
                EntryKind::File => {
                    fs::create_dir_all(path.parent().unwrap()).unwrap();
                    fs::write(&path, b"hello\n").unwrap();
                }
                EntryKind::Directory => {
                    fs::create_dir_all(&path).unwrap();
                }
                EntryKind::Symlink => {
                    fs::create_dir_all(path.parent().unwrap()).unwrap();
                    symlink(entry.link_target.as_deref().unwrap(), &path).unwrap();
                }
                EntryKind::Hardlink => {
                    fs::create_dir_all(path.parent().unwrap()).unwrap();
                    let target = rootfs.join(entry.link_target.as_deref().unwrap());
                    fs::hard_link(target, path).unwrap();
                }
            }
        }
    }

    #[test]
    fn maps_ir_architectures_to_debian_names() {
        assert_eq!(map_ir_architecture_to_deb("x86_64").unwrap(), "amd64");
        assert_eq!(map_ir_architecture_to_deb("aarch64").unwrap(), "arm64");
        assert_eq!(map_ir_architecture_to_deb("i686").unwrap(), "i386");
        assert_eq!(map_ir_architecture_to_deb("any").unwrap(), "all");
        let err = map_ir_architecture_to_deb("riscv64")
            .unwrap_err()
            .to_string();
        assert!(err.contains("unsupported architecture"), "{err}");
    }

    #[test]
    fn formats_versions_operators_and_alternatives() {
        assert_eq!(
            format_deb_version(&Version {
                epoch: Some(1),
                upstream: "2.3.4".to_string(),
                revision: Some("5".to_string()),
                raw: String::new(),
            }),
            "1:2.3.4-5"
        );
        assert_eq!(
            format_deb_version(&Version {
                epoch: None,
                upstream: "2.34".to_string(),
                revision: None,
                raw: String::new(),
            }),
            "2.34"
        );

        let dep = |op, version: &str| Dependency {
            name: "foo".to_string(),
            source_name: "foo".to_string(),
            constraint: Some(VersionConstraint {
                op,
                version: Version {
                    epoch: None,
                    upstream: version.to_string(),
                    revision: None,
                    raw: version.to_string(),
                },
            }),
        };
        assert_eq!(
            format_dependency(&dep(VersionOp::Lt, "2"), "Depends").unwrap(),
            "foo (<< 2)"
        );
        assert_eq!(
            format_dependency(&dep(VersionOp::Le, "2"), "Depends").unwrap(),
            "foo (<= 2)"
        );
        assert_eq!(
            format_dependency(&dep(VersionOp::Eq, "2"), "Depends").unwrap(),
            "foo (= 2)"
        );
        assert_eq!(
            format_dependency(&dep(VersionOp::Ge, "2"), "Depends").unwrap(),
            "foo (>= 2)"
        );
        assert_eq!(
            format_dependency(&dep(VersionOp::Gt, "2"), "Depends").unwrap(),
            "foo (>> 2)"
        );

        let group = DependencyGroup {
            alternatives: vec![
                Dependency {
                    name: "a".to_string(),
                    source_name: "a".to_string(),
                    constraint: None,
                },
                Dependency {
                    name: "b".to_string(),
                    source_name: "b".to_string(),
                    constraint: None,
                },
            ],
            raw: "a | b".to_string(),
        };
        assert_eq!(format_relation_group(&group, "Depends").unwrap(), "a | b");
    }

    #[test]
    fn builds_control_file_fields_and_multiline_description() {
        let mut ir = sample_ir();
        ir.description = Some("Short summary\nLong line\n\nAfter blank".to_string());
        let control = build_control_file(&ir).unwrap();
        assert!(control.contains("Package: hello\n"), "{control}");
        assert!(control.contains("Version: 1:2.3.4-5\n"), "{control}");
        assert!(control.contains("Architecture: amd64\n"), "{control}");
        assert!(
            control.contains("Maintainer: Ada Lovelace <ada@example.com>\n"),
            "{control}"
        );
        assert!(
            control.contains("Depends: libc6 (>= 2.34), libgtk-3-0 | libgtk-4-1\n"),
            "{control}"
        );
        assert!(control.contains("Suggests: python3\n"), "{control}");
        assert!(control.contains("Provides: hello-virtual\n"), "{control}");
        assert!(control.contains("Conflicts: old-hello\n"), "{control}");
        assert!(control.contains("Replaces: old-hello\n"), "{control}");
        assert!(
            control.contains("Homepage: https://example.com/hello\n"),
            "{control}"
        );
        assert!(
            control.contains("Description: Short summary\n Long line\n .\n After blank\n"),
            "{control}"
        );
    }

    #[test]
    fn round_trips_deb_bytes_through_reader_and_rootfs_unpacker() {
        let ir = sample_ir();
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path().join("rootfs");
        fs::create_dir_all(&rootfs).unwrap();
        write_sample_rootfs(&rootfs, &ir.files);

        let bytes = build_deb_bytes(&ir, &rootfs).unwrap();
        let package = read_deb_from(bytes.as_slice()).unwrap();
        assert_eq!(package.format_version, "2.0");

        let control = parse_control_tar(&package.control_tar).unwrap();
        assert_eq!(control.package, "hello");
        assert_eq!(control.version, "1:2.3.4-5");
        assert_eq!(control.architecture, "amd64");
        assert_eq!(
            control.maintainer.as_deref(),
            Some("Ada Lovelace <ada@example.com>")
        );
        assert_eq!(
            control.description.as_deref(),
            Some("Greeting program\nA small self-contained test package.")
        );
        assert_eq!(
            control.depends.as_deref(),
            Some("libc6 (>= 2.34), libgtk-3-0 | libgtk-4-1")
        );
        assert_eq!(control.suggests.as_deref(), Some("python3"));
        assert_eq!(control.provides.as_deref(), Some("hello-virtual"));
        assert_eq!(control.conflicts.as_deref(), Some("old-hello"));
        assert_eq!(control.replaces.as_deref(), Some("old-hello"));
        assert!(control.scripts.is_empty());

        let extracted = tmp.path().join("extracted");
        let manifest = unpack_data_tar(&package.data_tar, &extracted).unwrap();
        let paths: Vec<&str> = manifest.iter().map(|entry| entry.path.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "usr/bin/hello",
                "usr/bin/hello-hard",
                "usr/bin/hi",
                "usr/share/doc/hello"
            ]
        );
        let get = |path: &str| manifest.iter().find(|e| e.path == path).unwrap();
        assert_eq!(get("usr/bin/hello").kind, EntryKind::File);
        assert_eq!(get("usr/bin/hello").mode, 0o755);
        assert_eq!(get("usr/bin/hello").mtime, 1_234_567_890);
        assert_eq!(get("usr/bin/hi").kind, EntryKind::Symlink);
        assert_eq!(get("usr/bin/hi").link_target.as_deref(), Some("hello"));
        assert_eq!(get("usr/bin/hello-hard").kind, EntryKind::Hardlink);
        assert_eq!(
            get("usr/bin/hello-hard").link_target.as_deref(),
            Some("usr/bin/hello")
        );
        assert_eq!(get("usr/share/doc/hello").mode, 0o750);

        assert_eq!(
            fs::read(extracted.join("usr/bin/hello")).unwrap(),
            b"hello\n"
        );
        assert_eq!(
            fs::read_link(extracted.join("usr/bin/hi")).unwrap(),
            Path::new("hello")
        );
        assert_eq!(
            fs::symlink_metadata(extracted.join("usr/bin/hello-hard"))
                .unwrap()
                .ino(),
            fs::symlink_metadata(extracted.join("usr/bin/hello"))
                .unwrap()
                .ino()
        );
    }

    #[test]
    fn rejects_lifecycle_scripts_and_unsupported_architecture() {
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path().join("rootfs");
        fs::create_dir_all(&rootfs).unwrap();

        let mut ir = sample_ir();
        ir.scripts.push(crate::ir::LifecycleScript {
            event: crate::ir::LifecycleEvent::PostInstall,
            body: "echo hi\n".to_string(),
        });
        let err = build_deb_bytes(&ir, &rootfs).unwrap_err().to_string();
        assert!(err.contains("does not support lifecycle scripts"), "{err}");

        let mut ir = sample_ir();
        ir.architecture = "riscv64".to_string();
        let err = build_deb_bytes(&ir, &rootfs).unwrap_err().to_string();
        assert!(err.contains("cannot translate IR architecture"), "{err}");
    }
}

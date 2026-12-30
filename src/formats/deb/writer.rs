//! Debian `.deb` package writer.
//!
//! Builds the package natively in Rust:
//! - `control.tar.gz`: deb822 `control` metadata + optional maintainer scripts
//!   (`preinst`, `postinst`, `prerm`, `postrm`)
//! - `data.tar.gz`: package payload from the IR manifest + extracted rootfs
//! - outer `ar` container with `debian-binary`, `control.tar.gz`,
//!   `data.tar.gz` (in that order, as required by `.deb`)
//!
//! The writer never executes package scripts. Lifecycle script bodies from the
//! IR are mapped into Debian `preinst`/`postinst`/`prerm`/`postrm` scripts
//! using `case "$1" in ... esac`.
#![allow(dead_code)] // Some helpers are used by tests / future steps.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;

use anyhow::{Context, Result, bail};
use flate2::Compression;
use flate2::write::GzEncoder;

use crate::ir::{Dependency, DependencyGroup, LifecycleEvent, PackageIR, Version, VersionOp};
use crate::rootfs::{EntryKind, ManifestEntry};

/// Builds a Debian `.deb` from the IR and extracted rootfs.
///
/// Returns notes about things that could not be represented faithfully and
/// should be added to the conversion report.
pub fn write_deb_package(ir: &PackageIR, rootfs: &Path, output: &Path) -> Result<Vec<String>> {
    let mut notes = Vec::new();
    if let Some(license) = &ir.license {
        notes.push(format!(
            "License: {license} (no standard Debian control field; not emitted)"
        ));
    }
    let bytes = build_deb_bytes(ir, rootfs)?;
    fs::write(output, bytes)
        .with_context(|| format!("failed to write output package {}", output.display()))?;
    Ok(notes)
}

/// Builds the full `.deb` archive in memory (separated for unit tests).
fn build_deb_bytes(ir: &PackageIR, rootfs: &Path) -> Result<Vec<u8>> {
    let control = build_control_file(ir)?;
    let scripts = build_maintainer_scripts(ir)?;
    let mut config_files = Vec::new();
    for path in &ir.config_files {
        let normalized = path.trim_start_matches('/').trim_start_matches("./");
        if !normalized.is_empty() {
            config_files.push(format!("/{normalized}"));
        }
    }
    config_files.sort();
    config_files.dedup();
    let md5sums = build_md5sums(ir, rootfs)?;
    let control_tar = build_control_tar(
        package_mtime(ir),
        &control,
        &scripts,
        &config_files,
        &md5sums,
    )?;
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

/// Generates Debian maintainer scripts (`preinst`, `postinst`, `prerm`,
/// `postrm`) from the IR's lifecycle scripts.
fn build_maintainer_scripts(ir: &PackageIR) -> Result<Vec<(&'static str, String)>> {
    use std::collections::BTreeMap;

    let mut by_event: BTreeMap<LifecycleEvent, &str> = BTreeMap::new();
    for script in &ir.scripts {
        if by_event
            .insert(script.event, script.body.as_str())
            .is_some()
        {
            bail!("duplicate lifecycle script for event {:?}", script.event);
        }
    }
    if by_event.is_empty() {
        return Ok(Vec::new());
    }

    let pkg_ver = shell_single_quote(&format_deb_version(&ir.version));
    let mut out = Vec::new();

    // preinst: `install` -> PreInstall(new), `upgrade <old> <new>` -> PreUpgrade(new, old)
    let mut preinst_arms = Vec::new();
    if let Some(body) = by_event.get(&LifecycleEvent::PreInstall) {
        preinst_arms.push(format_case_arm(
            "install",
            &format!("set -- {pkg_ver}"),
            body,
        ));
    }
    if let Some(body) = by_event.get(&LifecycleEvent::PreUpgrade) {
        preinst_arms.push(format_case_arm(
            "upgrade",
            &format!(
                "set -- \"${{3:-{}}}\" \"$2\"",
                format_deb_version(&ir.version)
            ),
            body,
        ));
    }
    if !preinst_arms.is_empty() {
        out.push(("preinst", wrap_debian_script(&preinst_arms)));
    }

    // postinst: `configure` (no $2) -> PostInstall(new), `configure <old>` -> PostUpgrade(new, old)
    let post_install = by_event.get(&LifecycleEvent::PostInstall).copied();
    let post_upgrade = by_event.get(&LifecycleEvent::PostUpgrade).copied();
    if post_install.is_some() || post_upgrade.is_some() {
        let mut arm = String::from("  configure)\n");
        arm.push_str("    if [ -n \"$2\" ]; then\n");
        if let Some(body) = post_upgrade {
            arm.push_str(&format!("      set -- {pkg_ver} \"$2\"\n"));
            arm.push_str(&verbatim_script(body));
        } else {
            arm.push_str("      :\n");
        }
        arm.push_str("    else\n");
        if let Some(body) = post_install {
            arm.push_str(&format!("      set -- {pkg_ver}\n"));
            arm.push_str(&verbatim_script(body));
        } else {
            arm.push_str("      :\n");
        }
        arm.push_str("    fi\n");
        arm.push_str("    ;;\n");
        out.push(("postinst", wrap_debian_script(&[arm])));
    }

    // prerm: `remove` -> PreRemove(old)
    let mut arms = Vec::new();
    for (action, event) in [
        ("remove", LifecycleEvent::PreRemove),
        ("upgrade", LifecycleEvent::PreRemoveOnUpgrade),
    ] {
        if let Some(body) = by_event.get(&event) {
            arms.push(format_case_arm(action, &format!("set -- {pkg_ver}"), body));
        }
    }
    if !arms.is_empty() {
        out.push(("prerm", wrap_debian_script(&arms)));
    }

    // postrm: `remove` -> PostRemove(old)
    let mut arms = Vec::new();
    for (action, event) in [
        ("remove", LifecycleEvent::PostRemove),
        ("upgrade", LifecycleEvent::PostRemoveOnUpgrade),
    ] {
        if let Some(body) = by_event.get(&event) {
            arms.push(format_case_arm(action, &format!("set -- {pkg_ver}"), body));
        }
    }
    if !arms.is_empty() {
        out.push(("postrm", wrap_debian_script(&arms)));
    }

    Ok(out)
}

fn format_case_arm(action: &str, set_args: &str, body: &str) -> String {
    let mut out = format!("  {action})\n    {set_args}\n");
    out.push_str(&verbatim_script(body));
    out.push_str("    ;;\n");
    out
}

/// Emits a script body verbatim (no indentation) so heredoc delimiters and
/// multi-line string literals stay intact at column 0.
fn verbatim_script(body: &str) -> String {
    if body.is_empty() {
        "    :\n".to_string()
    } else if body.ends_with('\n') {
        body.to_string()
    } else {
        format!("{body}\n")
    }
}

fn wrap_debian_script(arms: &[String]) -> String {
    let mut out = String::from("#!/bin/sh\nset -e\n\ncase \"$1\" in\n");
    for arm in arms {
        out.push_str(arm);
    }
    out.push_str("esac\n");
    out
}

fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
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
    let total_bytes: u64 = ir
        .files
        .iter()
        .filter(|entry| entry.kind == EntryKind::File)
        .map(|entry| entry.size)
        .sum();
    let installed_kib = if total_bytes == 0 {
        0
    } else {
        total_bytes.div_ceil(1024)
    };
    push_field(&mut out, "Installed-Size", &installed_kib.to_string())?;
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
        "armv7h" => "armhf",
        "riscv64" => "riscv64",
        "any" => "all",
        other => bail!(
            "unsupported architecture {other:?} for .deb target \
             (supported: x86_64, aarch64, i686, armv7h, riscv64, any)"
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

/// Builds `control.tar` containing `control`, optional `md5sums`, optional
/// `conffiles`, and optional maintainer scripts.
fn build_control_tar(
    mtime: u64,
    control: &str,
    scripts: &[(&'static str, String)],
    config_files: &[String],
    md5sums: &str,
) -> Result<Vec<u8>> {
    let mut builder = tar::Builder::new(Vec::new());
    append_control_entry(&mut builder, "control", control.as_bytes(), 0o644, mtime)?;
    if !md5sums.is_empty() {
        append_control_entry(&mut builder, "md5sums", md5sums.as_bytes(), 0o644, mtime)?;
    }
    if !config_files.is_empty() {
        let body = format!("{}\n", config_files.join("\n"));
        append_control_entry(&mut builder, "conffiles", body.as_bytes(), 0o644, mtime)?;
    }
    for (name, body) in scripts {
        append_control_entry(&mut builder, name, body.as_bytes(), 0o755, mtime)?;
    }
    builder
        .into_inner()
        .context("failed to finish control tarball")
}

/// Computes `md5sums` entries (`<32-hex>  <path>\n`) for all regular files.
fn build_md5sums(ir: &PackageIR, rootfs: &Path) -> Result<String> {
    let mut out = String::new();
    for entry in &ir.files {
        if entry.kind != EntryKind::File {
            continue;
        }
        let path = rootfs.join(&entry.path);
        let bytes = fs::read(&path).with_context(|| {
            format!("failed to read rootfs file {} for md5sums", path.display())
        })?;
        let digest = md5_hex(&bytes);
        out.push_str(&format!("{digest}  {}\n", entry.path));
    }
    Ok(out)
}

/// Minimal pure-Rust MD5 (RFC 1321) returning lowercase hex.
fn md5_hex(input: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let mut data = input.to_vec();
    let bit_len = (input.len() as u64) * 8;
    data.push(0x80);
    while (data.len() % 64) != 56 {
        data.push(0);
    }
    data.extend_from_slice(&bit_len.to_le_bytes());

    let (mut a0, mut b0, mut c0, mut d0) =
        (0x67452301u32, 0xefcdab89u32, 0x98badcfeu32, 0x10325476u32);
    for chunk in data.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, word) in m.iter_mut().enumerate() {
            *word = u32::from_le_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | (!b & d), i),
                16..=31 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = temp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = String::with_capacity(32);
    for word in [a0, b0, c0, d0] {
        for byte in word.to_le_bytes() {
            out.push_str(&format!("{byte:02x}"));
        }
    }
    out
}

fn append_control_entry(
    builder: &mut tar::Builder<Vec<u8>>,
    name: &str,
    data: &[u8],
    mode: u32,
    mtime: u64,
) -> Result<()> {
    let mut header = tar::Header::new_gnu();
    header.set_size(data.len() as u64);
    header.set_mode(mode);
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
        .append_data(&mut header, name, data)
        .with_context(|| format!("failed to append `{name}` to control tarball"))
}

/// Builds `data.tar` from the manifest and extracted rootfs.
fn build_data_tar(ir: &PackageIR, rootfs: &Path) -> Result<Vec<u8>> {
    let mut builder = tar::Builder::new(Vec::new());
    // dpkg needs every parent directory listed before its contents, but RPMs
    // often omit them from the payload.
    let mut listed: std::collections::BTreeSet<&str> =
        ir.files.iter().map(|entry| entry.path.as_str()).collect();
    for entry in &ir.files {
        let mut parents: Vec<&str> = entry
            .path
            .match_indices('/')
            .map(|(end, _)| &entry.path[..end])
            .collect();
        parents.retain(|parent| listed.insert(parent));
        for parent in parents {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Directory);
            header.set_mode(0o755);
            header.set_uid(0);
            header.set_gid(0);
            header.set_mtime(entry.mtime);
            header.set_size(0);
            builder
                .append_data(&mut header, format!("{parent}/"), std::io::empty())
                .with_context(|| format!("failed to add parent directory {parent}"))?;
        }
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
            license: None,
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
            config_files: Vec::new(),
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
        assert_eq!(map_ir_architecture_to_deb("armv7h").unwrap(), "armhf");
        assert_eq!(map_ir_architecture_to_deb("riscv64").unwrap(), "riscv64");
        assert_eq!(map_ir_architecture_to_deb("any").unwrap(), "all");
        let err = map_ir_architecture_to_deb("sparc64")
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
        assert!(control.contains("Installed-Size: 1\n"), "{control}");
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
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
                "usr",
                "usr/bin",
                "usr/bin/hello",
                "usr/bin/hello-hard",
                "usr/bin/hi",
                "usr/share",
                "usr/share/doc",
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
    fn writes_maintainer_scripts_and_rejects_unsupported_architecture() {
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path().join("rootfs");
        fs::create_dir_all(&rootfs).unwrap();
        write_sample_rootfs(&rootfs, &sample_ir().files);

        let mut ir = sample_ir();
        ir.scripts = vec![
            crate::ir::LifecycleScript {
                event: crate::ir::LifecycleEvent::PreInstall,
                body: "echo pre_in:$1\n".to_string(),
            },
            crate::ir::LifecycleScript {
                event: crate::ir::LifecycleEvent::PostInstall,
                body: "echo post_in:$1\n".to_string(),
            },
            crate::ir::LifecycleScript {
                event: crate::ir::LifecycleEvent::PreUpgrade,
                body: "echo pre_up:$1:$2\n".to_string(),
            },
            crate::ir::LifecycleScript {
                event: crate::ir::LifecycleEvent::PostUpgrade,
                body: "echo post_up:$1:$2\n".to_string(),
            },
            crate::ir::LifecycleScript {
                event: crate::ir::LifecycleEvent::PreRemove,
                body: "echo pre_rm:$1\n".to_string(),
            },
            crate::ir::LifecycleScript {
                event: crate::ir::LifecycleEvent::PostRemove,
                body: "echo post_rm:$1\n".to_string(),
            },
        ];
        let bytes = build_deb_bytes(&ir, &rootfs).unwrap();
        let package = read_deb_from(bytes.as_slice()).unwrap();
        let control = parse_control_tar(&package.control_tar).unwrap();
        assert!(control.scripts.preinst.unwrap().contains("echo pre_in:$1"));
        assert!(
            control
                .scripts
                .postinst
                .unwrap()
                .contains("echo post_in:$1")
        );
        assert!(control.scripts.prerm.unwrap().contains("echo pre_rm:$1"));
        assert!(control.scripts.postrm.unwrap().contains("echo post_rm:$1"));

        let mut ir = sample_ir();
        ir.architecture = "sparc64".to_string();
        let err = build_deb_bytes(&ir, &rootfs).unwrap_err().to_string();
        assert!(err.contains("cannot translate IR architecture"), "{err}");
    }
}

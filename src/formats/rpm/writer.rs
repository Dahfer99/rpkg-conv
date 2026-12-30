//! RPM package writer that shells out to nFPM.
//!
//! nFPM reads a JSON config (JSON is valid YAML), packages a directory tree
//! into `.rpm`, and is invoked as a subprocess:
//! `nfpm package --packager rpm --config <file> --target <output>`.
//!
//! This module turns a [`PackageIR`] + extracted rootfs into that nFPM config
//! and runs it. Lifecycle scripts from the IR are written to temporary files
//! and handed to nFPM via `scripts` (`preinstall`/`postinstall`/`preremove`/
//! `postremove`). Package scripts are never executed during conversion.
#![allow(dead_code)] // Some helpers are used by tests / future steps.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, bail};
use serde::Serialize;

use crate::ir::{Dependency, DependencyGroup, LifecycleEvent, PackageIR, Version, VersionOp};
use crate::rootfs::{EntryKind, ManifestEntry};

/// JSON config format expected by nFPM. Only the fields we need are included.
#[derive(Debug, Serialize)]
struct NfpmConfig {
    name: String,
    arch: String,
    platform: String,
    version: String,
    release: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    epoch: Option<String>,
    /// `none` disables nFPM's semver validation so package versions pass
    /// through unchanged (including `~` pre-release versions).
    version_schema: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    maintainer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    homepage: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    license: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    depends: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    recommends: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    suggests: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    provides: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    conflicts: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    replaces: Vec<String>,
    /// Don't let nFPM treat `*`, `?`, `[` inside file names as glob patterns.
    disable_globbing: bool,
    contents: Vec<NfpmContent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scripts: Option<NfpmScripts>,
}

/// Lifecycle script paths accepted by nFPM for RPM targets.
#[derive(Debug, Serialize, Default)]
struct NfpmScripts {
    #[serde(skip_serializing_if = "Option::is_none")]
    preinstall: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    postinstall: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    preremove: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    postremove: Option<String>,
}

/// One entry in nFPM's `contents` list.
#[derive(Debug, Serialize)]
struct NfpmContent {
    /// For files/directories: path in the extracted rootfs.
    /// For symlinks: the symlink target string.
    #[serde(skip_serializing_if = "Option::is_none")]
    src: Option<String>,
    /// Destination path inside the package, always absolute (`/usr/bin/...`).
    dst: String,
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    kind: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    file_info: Option<NfpmFileInfo>,
}

/// File metadata nFPM writes into the package header/cpio entries.
#[derive(Debug, Serialize)]
struct NfpmFileInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    owner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    group: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mode: Option<u32>,
    /// RFC 3339 timestamp, e.g. `2009-02-13T23:31:30Z`.
    #[serde(skip_serializing_if = "Option::is_none")]
    mtime: Option<String>,
}

/// Parsed RPM version fields (`epoch`, `version`, `release`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct RpmVersion {
    epoch: Option<u32>,
    version: String,
    release: String,
}

/// Builds an `.rpm` from the IR and extracted rootfs using nFPM.
///
/// Returns notes about things that could not be represented faithfully and
/// should be added to the conversion report (for example hard links flattened
/// to regular files, dropped `Breaks`/`Section`/`Priority` entries).
pub fn write_rpm_package(ir: &PackageIR, rootfs: &Path, output: &Path) -> Result<Vec<String>> {
    let work = tempfile::tempdir().context("failed to create temp directory for nFPM config")?;
    let (config, notes) = build_config(ir, rootfs, work.path())?;

    let config_path = work.path().join("nfpm.json");
    let json = serde_json::to_string_pretty(&config)
        .context("failed to serialize nFPM configuration to JSON")?;
    fs::write(&config_path, json)
        .with_context(|| format!("failed to write nFPM config {}", config_path.display()))?;

    let result = Command::new("nfpm")
        .arg("package")
        .arg("--config")
        .arg(&config_path)
        .arg("--packager")
        .arg("rpm")
        .arg("--target")
        .arg(output)
        .output()
        .context("failed to run `nfpm` (is nFPM installed and available in PATH?)")?;

    if !result.status.success() {
        bail!(
            "nFPM failed with status {}\nstdout:\n{}\nstderr:\n{}",
            result.status,
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
    }

    if !output.exists() {
        bail!(
            "nFPM reported success but output package {} was not created",
            output.display()
        );
    }

    Ok(notes)
}

fn is_system_dir(path: &str) -> bool {
    matches!(
        path.trim_end_matches('/'),
        "etc"
            | "opt"
            | "usr"
            | "usr/bin"
            | "usr/sbin"
            | "usr/lib"
            | "usr/lib64"
            | "usr/include"
            | "usr/libexec"
            | "usr/share"
            | "usr/share/applications"
            | "usr/share/doc"
            | "usr/share/man"
            | "usr/share/man/man1"
            | "var"
            | "var/lib"
    )
}

/// Converts the IR into the serde-serializable nFPM config.
/// Kept separate from process execution so it can be unit-tested.
fn build_config(
    ir: &PackageIR,
    rootfs: &Path,
    work_dir: &Path,
) -> Result<(NfpmConfig, Vec<String>)> {
    let arch = map_ir_architecture_to_rpm(&ir.architecture).with_context(|| {
        format!(
            "cannot translate IR architecture {:?} to an RPM architecture",
            ir.architecture
        )
    })?;
    let version = to_rpm_version(&ir.version)
        .context("cannot convert package version to RPM epoch/version/release")?;

    let mut notes: Vec<String> = Vec::new();

    // RPM has no separate Pre-Depends concept; merge them into Requires.
    let mut depends = Vec::new();
    if !ir.relations.pre_depends.is_empty() {
        notes.push(format!(
            "Pre-Depends: {} (merged into RPM Requires; RPM has no separate Pre-Depends field)",
            join_raw_groups(&ir.relations.pre_depends)
        ));
        append_relation_list(
            &mut depends,
            &ir.relations.pre_depends,
            "Pre-Depends",
            &mut notes,
        )?;
    }
    append_relation_list(&mut depends, &ir.relations.depends, "Depends", &mut notes)?;

    let recommends = format_relation_list(&ir.relations.recommends, "Recommends", &mut notes)?;
    let suggests = format_relation_list(&ir.relations.suggests, "Suggests", &mut notes)?;
    let provides = format_relation_list(&ir.relations.provides, "Provides", &mut notes)?;
    let conflicts = format_relation_list(&ir.relations.conflicts, "Conflicts", &mut notes)?;
    let replaces = format_relation_list(&ir.relations.replaces, "Replaces", &mut notes)?;

    // RPM has no separate Breaks field; report them as dropped.
    for group in &ir.relations.breaks {
        notes.push(format!(
            "Breaks: {} (RPM target has no separate Breaks field; not emitted)",
            group.raw
        ));
    }
    if let Some(section) = &ir.section {
        notes.push(format!(
            "Section: {section} (no RPM metadata mapping; not emitted)"
        ));
    }
    if let Some(priority) = &ir.priority {
        notes.push(format!(
            "Priority: {priority} (no RPM metadata mapping; not emitted)"
        ));
    }

    let config_set: std::collections::BTreeSet<&str> = ir
        .config_files
        .iter()
        .map(|p| p.trim_start_matches('/').trim_start_matches("./"))
        .collect();
    let mut contents = Vec::with_capacity(ir.files.len());
    for entry in &ir.files {
        // Fedora's `filesystem` package owns these; claiming them too can make
        // the install fail with a file conflict.
        if entry.kind == EntryKind::Directory && is_system_dir(&entry.path) {
            continue;
        }
        contents.push(make_content(
            entry,
            rootfs,
            config_set.contains(entry.path.as_str()),
            &mut notes,
        )?);
    }

    let scripts = write_rpm_scripts(ir, work_dir, &mut notes)?;

    let config = NfpmConfig {
        name: ir.name.clone(),
        arch,
        platform: "linux".to_string(),
        version: version.version,
        release: version.release,
        epoch: version.epoch.map(|epoch| epoch.to_string()),
        version_schema: "none".to_string(),
        maintainer: ir.maintainer.clone(),
        description: ir.description.clone(),
        homepage: ir.homepage.clone(),
        license: ir.license.clone(),
        depends,
        recommends,
        suggests,
        provides,
        conflicts,
        replaces,
        disable_globbing: true,
        contents,
        scripts,
    };

    Ok((config, notes))
}

/// Writes RPM scriptlet wrappers (`preinstall`, `postinstall`, `preremove`,
/// `postremove`) to `<work_dir>/scripts/` and returns their paths for nFPM.
fn write_rpm_scripts(
    ir: &PackageIR,
    work_dir: &Path,
    notes: &mut Vec<String>,
) -> Result<Option<NfpmScripts>> {
    if ir.scripts.is_empty() {
        return Ok(None);
    }

    let mut by_event: BTreeMap<LifecycleEvent, &str> = BTreeMap::new();
    for script in &ir.scripts {
        if by_event
            .insert(script.event, script.body.as_str())
            .is_some()
        {
            bail!("duplicate lifecycle script for event {:?}", script.event);
        }
    }

    let scripts_dir = work_dir.join("scripts");
    fs::create_dir_all(&scripts_dir)
        .with_context(|| format!("failed to create {}", scripts_dir.display()))?;

    let mut out = NfpmScripts::default();
    let mut has_any = false;

    let write_one = |filename: &str, content: String| -> Result<String> {
        let path = scripts_dir.join(filename);
        fs::write(&path, content)
            .with_context(|| format!("failed to write script {}", path.display()))?;
        path.to_str()
            .with_context(|| format!("non-UTF-8 script path {}", path.display()))
            .map(str::to_string)
    };

    // RPM passes $1 = number of installed instances after the transaction:
    //   %pre / %post:   1 = fresh install, >=2 = upgrade
    //   %preun / %postun: 0 = final removal, >=1 = upgrade
    if let Some(body) = build_install_upgrade_script(
        by_event.get(&LifecycleEvent::PreInstall).copied(),
        by_event.get(&LifecycleEvent::PreUpgrade).copied(),
        &ir.version.raw,
    ) {
        out.preinstall = Some(write_one("preinstall.sh", body)?);
        has_any = true;
    }
    if let Some(body) = build_install_upgrade_script(
        by_event.get(&LifecycleEvent::PostInstall).copied(),
        by_event.get(&LifecycleEvent::PostUpgrade).copied(),
        &ir.version.raw,
    ) {
        out.postinstall = Some(write_one("postinstall.sh", body)?);
        has_any = true;
    }
    if let Some(body) = build_remove_script(
        by_event.get(&LifecycleEvent::PreRemove).copied(),
        &ir.version.raw,
    ) {
        out.preremove = Some(write_one("preremove.sh", body)?);
        has_any = true;
    }
    if let Some(body) = build_remove_script(
        by_event.get(&LifecycleEvent::PostRemove).copied(),
        &ir.version.raw,
    ) {
        out.postremove = Some(write_one("postremove.sh", body)?);
        has_any = true;
    }

    if has_any {
        notes.push(
            "RPM scriptlets do not receive old/new version strings as $1/$2; upgrade hooks \
             receive only the new package version"
                .to_string(),
        );
    }

    Ok(has_any.then_some(out))
}

fn build_install_upgrade_script(
    on_install: Option<&str>,
    on_upgrade: Option<&str>,
    pkg_ver: &str,
) -> Option<String> {
    if on_install.is_none() && on_upgrade.is_none() {
        return None;
    }
    let ver = shell_single_quote(pkg_ver);
    let mut out = String::from("#!/bin/sh\nset -e\nif [ \"${1:-1}\" -ge 2 ]; then\n");
    if let Some(body) = on_upgrade {
        out.push_str(&format!("set -- {ver} \"\"\n"));
        out.push_str(&verbatim_script(body));
    } else {
        out.push_str(":\n");
    }
    out.push_str("else\n");
    if let Some(body) = on_install {
        out.push_str(&format!("set -- {ver}\n"));
        out.push_str(&verbatim_script(body));
    } else {
        out.push_str(":\n");
    }
    out.push_str("fi\n");
    Some(out)
}

fn build_remove_script(on_remove: Option<&str>, pkg_ver: &str) -> Option<String> {
    let body = on_remove?;
    let ver = shell_single_quote(pkg_ver);
    let mut out = format!("#!/bin/sh\nset -e\nif [ \"${{1:-0}}\" -eq 0 ]; then\nset -- {ver}\n");
    out.push_str(&verbatim_script(body));
    out.push_str("fi\n");
    Some(out)
}

fn verbatim_script(body: &str) -> String {
    if body.is_empty() {
        ":\n".to_string()
    } else if body.ends_with('\n') {
        body.to_string()
    } else {
        format!("{body}\n")
    }
}

fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// Maps canonical IR architecture names to RPM architecture names.
fn map_ir_architecture_to_rpm(arch: &str) -> Result<String> {
    let mapped = match arch {
        "x86_64" => "x86_64",
        "aarch64" => "aarch64",
        "i686" => "i686",
        "armv7h" => "armv7hl",
        "riscv64" => "riscv64",
        "any" => "noarch",
        other => bail!(
            "unsupported architecture {other:?} for RPM target \
             (supported: x86_64, aarch64, i686, armv7h, riscv64, any)"
        ),
    };
    Ok(mapped.to_string())
}

/// Converts the IR [`Version`] into RPM epoch/version/release fields.
fn to_rpm_version(version: &Version) -> Result<RpmVersion> {
    let upstream = version.upstream.as_str();
    if upstream.is_empty() {
        bail!("cannot create RPM version from an empty upstream version");
    }
    if upstream.contains('-') {
        bail!(
            "upstream version {upstream:?} contains '-', which is not allowed in an RPM version \
             (use a local fix or map the version manually)"
        );
    }
    if upstream.contains(':') || upstream.chars().any(|c| c.is_whitespace() || c == '/') {
        bail!("upstream version {upstream:?} contains characters not allowed in an RPM version");
    }

    let release = version.revision.clone().unwrap_or_else(|| "1".to_string());
    if release.is_empty() {
        bail!("cannot create RPM release from an empty version revision");
    }
    if release.contains('-') || release.contains(':') || release.chars().any(char::is_whitespace) {
        bail!("version revision {release:?} is not a valid RPM release");
    }

    Ok(RpmVersion {
        epoch: version.epoch,
        version: upstream.to_string(),
        release,
    })
}

/// Renders a constraint version as an RPM EVR string.
///
/// Unlike package versions, dependency constraints do not get a default
/// release when the source omitted one.
fn format_rpm_constraint_version(version: &Version) -> Result<String> {
    let upstream = version.upstream.as_str();
    if upstream.is_empty() {
        bail!("constraint has an empty upstream version");
    }
    if upstream.contains('-') {
        bail!(
            "constraint version {upstream:?} contains '-', which is not allowed in an RPM version"
        );
    }
    if upstream.contains(':') || upstream.chars().any(|c| c.is_whitespace() || c == '/') {
        bail!("constraint version {upstream:?} contains characters not allowed in an RPM version");
    }

    let mut out = String::new();
    if let Some(epoch) = version.epoch {
        out.push_str(&epoch.to_string());
        out.push(':');
    }
    out.push_str(upstream);
    if let Some(revision) = &version.revision {
        if revision.is_empty()
            || revision.contains('-')
            || revision.contains(':')
            || revision.chars().any(char::is_whitespace)
        {
            bail!("constraint revision {revision:?} is not a valid RPM release");
        }
        out.push('-');
        out.push_str(revision);
    }
    Ok(out)
}

/// Formats a list of relationship groups for nFPM.
fn format_relation_list(
    groups: &[DependencyGroup],
    field_name: &str,
    notes: &mut Vec<String>,
) -> Result<Vec<String>> {
    let mut out = Vec::new();
    append_relation_list(&mut out, groups, field_name, notes)?;
    Ok(out)
}

/// Appends formatted relationship groups to an existing vector.
fn append_relation_list(
    out: &mut Vec<String>,
    groups: &[DependencyGroup],
    field_name: &str,
    notes: &mut Vec<String>,
) -> Result<()> {
    for group in groups {
        out.push(format_relation_group(group, field_name, notes)?);
    }
    Ok(())
}

/// Formats one dependency group. Multiple alternatives use RPM boolean syntax
/// `(a or b)` (supported by RPM 4.13+).
fn format_relation_group(
    group: &DependencyGroup,
    field_name: &str,
    notes: &mut Vec<String>,
) -> Result<String> {
    if group.alternatives.is_empty() {
        bail!("RPM {field_name} group {:?} has no alternatives", group.raw);
    }
    if group.alternatives.len() == 1 {
        return format_dependency(&group.alternatives[0])
            .with_context(|| format!("cannot format {field_name} entry {:?}", group.raw));
    }
    let mut parts = Vec::with_capacity(group.alternatives.len());
    for alternative in &group.alternatives {
        parts.push(
            format_dependency(alternative)
                .with_context(|| format!("cannot format {field_name} entry {:?}", group.raw))?,
        );
    }
    let expr = format!("({})", parts.join(" or "));
    notes.push(format!(
        "alternative {field_name} {:?} emitted as RPM boolean dependency {expr:?} (requires RPM 4.13+)",
        group.raw
    ));
    Ok(expr)
}

/// Formats one dependency as `name`, `name>=version`, etc.
fn format_dependency(dependency: &Dependency) -> Result<String> {
    if dependency.name.is_empty() {
        bail!("dependency has an empty package name");
    }
    let mut out = dependency.name.clone();
    if let Some(constraint) = &dependency.constraint {
        let op = match constraint.op {
            VersionOp::Lt => "<",
            VersionOp::Le => "<=",
            VersionOp::Eq => "=",
            VersionOp::Ge => ">=",
            VersionOp::Gt => ">",
        };
        let version = format_rpm_constraint_version(&constraint.version)
            .with_context(|| format!("invalid constraint version {:?}", constraint.version.raw))?;
        out.push_str(op);
        out.push_str(&version);
    }
    Ok(out)
}

/// Turns one manifest row into an nFPM content entry.
fn make_content(
    entry: &ManifestEntry,
    rootfs: &Path,
    is_config: bool,
    notes: &mut Vec<String>,
) -> Result<NfpmContent> {
    let dst = format!("/{}", entry.path);

    match entry.kind {
        EntryKind::File => {
            let src_path = rootfs.join(&entry.path);
            let src = src_path
                .to_str()
                .with_context(|| format!("non-UTF-8 rootfs path for {}", src_path.display()))?
                .to_string();
            Ok(NfpmContent {
                src: Some(src),
                dst,
                kind: is_config.then_some("config|noreplace"),
                file_info: Some(make_file_info(entry)),
            })
        }
        EntryKind::Directory => Ok(NfpmContent {
            src: None,
            dst,
            kind: Some("dir"),
            file_info: Some(make_file_info(entry)),
        }),
        EntryKind::Symlink => {
            let target = entry
                .link_target
                .clone()
                .with_context(|| format!("symlink {} has no target", entry.path))?;
            Ok(NfpmContent {
                // For nFPM symlink entries, `src` is the link target string.
                src: Some(target),
                dst,
                kind: Some("symlink"),
                file_info: None,
            })
        }
        EntryKind::Hardlink => {
            // nFPM has no hardlink content type; copy as a regular file so the
            // contents survive, and report the lost hardlink relationship.
            notes.push(format!(
                "hard link `{}` -> `{}` was written as a regular file \
                 (nFPM RPM writer has no hard link content type)",
                entry.path,
                entry.link_target.as_deref().unwrap_or("?")
            ));
            let src_path = rootfs.join(&entry.path);
            let src = src_path
                .to_str()
                .with_context(|| format!("non-UTF-8 rootfs path for {}", src_path.display()))?
                .to_string();
            Ok(NfpmContent {
                src: Some(src),
                dst,
                kind: None,
                file_info: Some(make_file_info(entry)),
            })
        }
    }
}

/// Builds nFPM `file_info` from a manifest entry.
fn make_file_info(entry: &ManifestEntry) -> NfpmFileInfo {
    NfpmFileInfo {
        owner: entry.owner.clone(),
        group: entry.group.clone(),
        mode: Some(entry.mode),
        mtime: Some(format_rfc3339(entry.mtime)),
    }
}

/// Joins raw relationship group texts for report notes.
fn join_raw_groups(groups: &[DependencyGroup]) -> String {
    groups
        .iter()
        .map(|group| group.raw.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Formats a Unix timestamp in seconds as an RFC 3339 UTC string.
fn format_rfc3339(unix_seconds: u64) -> String {
    let days = (unix_seconds / 86_400) as i64;
    let seconds_of_day = unix_seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    let hour = seconds_of_day / 3600;
    let minute = (seconds_of_day % 3600) / 60;
    let second = seconds_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Converts days since 1970-01-01 into `(year, month, day)`.
/// Uses Howard Hinnant's `civil_from_days` algorithm (public domain).
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    (year, month as u32, day as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{
        ConversionReport, Dependency, DependencyGroup, LifecycleEvent, LifecycleScript,
        PackageRelations, Version, VersionConstraint, VersionOp,
    };
    use crate::rootfs::EntryKind;

    fn sample_ir() -> PackageIR {
        PackageIR {
            source_format: "deb".to_string(),
            name: "hello".to_string(),
            version: Version {
                epoch: Some(1),
                upstream: "2.3.4".to_string(),
                revision: Some("5".to_string()),
                raw: "1:2.3.4-5".to_string(),
            },
            architecture: "x86_64".to_string(),
            description: Some("Greeting program".to_string()),
            maintainer: Some("Ada <ada@example.com>".to_string()),
            homepage: Some("https://example.com".to_string()),
            section: Some("utils".to_string()),
            priority: Some("optional".to_string()),
            license: None,
            relations: PackageRelations {
                pre_depends: vec![DependencyGroup {
                    alternatives: vec![Dependency {
                        name: "libc6".to_string(),
                        source_name: "libc6".to_string(),
                        constraint: None,
                    }],
                    raw: "libc6".to_string(),
                }],
                depends: vec![DependencyGroup {
                    alternatives: vec![Dependency {
                        name: "glibc".to_string(),
                        source_name: "libc6".to_string(),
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
                    raw: "libc6 (>= 2.34)".to_string(),
                }],
                recommends: vec![DependencyGroup {
                    alternatives: vec![Dependency {
                        name: "zlib-ng-compat".to_string(),
                        source_name: "zlib1g".to_string(),
                        constraint: None,
                    }],
                    raw: "zlib1g".to_string(),
                }],
                suggests: vec![DependencyGroup {
                    alternatives: vec![Dependency {
                        name: "python3".to_string(),
                        source_name: "python3".to_string(),
                        constraint: None,
                    }],
                    raw: "python3".to_string(),
                }],
                breaks: vec![DependencyGroup {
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
            ],
            report: ConversionReport::default(),
        }
    }

    #[test]
    fn maps_ir_architectures_to_rpm() {
        assert_eq!(map_ir_architecture_to_rpm("x86_64").unwrap(), "x86_64");
        assert_eq!(map_ir_architecture_to_rpm("aarch64").unwrap(), "aarch64");
        assert_eq!(map_ir_architecture_to_rpm("i686").unwrap(), "i686");
        assert_eq!(map_ir_architecture_to_rpm("armv7h").unwrap(), "armv7hl");
        assert_eq!(map_ir_architecture_to_rpm("riscv64").unwrap(), "riscv64");
        assert_eq!(map_ir_architecture_to_rpm("any").unwrap(), "noarch");
        assert!(map_ir_architecture_to_rpm("sparc64").is_err());
    }

    #[test]
    fn converts_package_version_and_rejects_invalid_versions() {
        let rpm = to_rpm_version(&Version {
            epoch: None,
            upstream: "1.2.3".to_string(),
            revision: None,
            raw: "1.2.3".to_string(),
        })
        .unwrap();
        assert_eq!(rpm.epoch, None);
        assert_eq!(rpm.version, "1.2.3");
        assert_eq!(rpm.release, "1");

        let err = to_rpm_version(&Version {
            epoch: None,
            upstream: "1.0-beta".to_string(),
            revision: Some("1".to_string()),
            raw: "1.0-beta-1".to_string(),
        })
        .unwrap_err()
        .to_string();
        assert!(err.contains("contains '-'"), "{err}");

        let err = to_rpm_version(&Version {
            epoch: None,
            upstream: "1.0".to_string(),
            revision: Some("1-2".to_string()),
            raw: "1.0-1-2".to_string(),
        })
        .unwrap_err()
        .to_string();
        assert!(err.contains("not a valid RPM release"), "{err}");
    }

    #[test]
    fn formats_dependencies_with_constraints() {
        let dependency = Dependency {
            name: "glibc".to_string(),
            source_name: "libc6".to_string(),
            constraint: Some(VersionConstraint {
                op: VersionOp::Ge,
                version: Version {
                    epoch: None,
                    upstream: "2.34".to_string(),
                    revision: None,
                    raw: "2.34".to_string(),
                },
            }),
        };
        assert_eq!(format_dependency(&dependency).unwrap(), "glibc>=2.34");

        let dependency = Dependency {
            name: "foo".to_string(),
            source_name: "foo".to_string(),
            constraint: Some(VersionConstraint {
                op: VersionOp::Eq,
                version: Version {
                    epoch: Some(1),
                    upstream: "2.0".to_string(),
                    revision: Some("3".to_string()),
                    raw: "1:2.0-3".to_string(),
                },
            }),
        };
        assert_eq!(format_dependency(&dependency).unwrap(), "foo=1:2.0-3");
    }

    #[test]
    fn builds_nfpm_config_and_reports_lossy_fields() {
        let ir = sample_ir();
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = Path::new("/tmp/opencode/fake-rootfs");
        let (config, notes) = build_config(&ir, rootfs, tmp.path()).unwrap();
        let value = serde_json::to_value(&config).unwrap();

        assert_eq!(value["name"], "hello");
        assert_eq!(value["arch"], "x86_64");
        assert_eq!(value["version"], "2.3.4");
        assert_eq!(value["release"], "5");
        assert_eq!(value["epoch"], "1");
        assert_eq!(value["version_schema"], "none");
        // Pre-Depends merged before Depends.
        assert_eq!(value["depends"][0], "libc6");
        assert_eq!(value["depends"][1], "glibc>=2.34");
        assert_eq!(value["recommends"][0], "zlib-ng-compat");
        assert_eq!(value["suggests"][0], "python3");
        assert_eq!(value["disable_globbing"], true);

        let contents = value["contents"].as_array().unwrap();
        assert_eq!(contents.len(), 2);
        assert_eq!(contents[0]["dst"], "/usr/bin/hello");
        assert_eq!(contents[0]["file_info"]["mode"], 493);
        assert_eq!(contents[1]["dst"], "/usr/bin/hi");
        assert_eq!(contents[1]["type"], "symlink");
        assert_eq!(contents[1]["src"], "hello");

        for expected in [
            "Pre-Depends: libc6",
            "Breaks: old-hello",
            "Section: utils",
            "Priority: optional",
        ] {
            assert!(
                notes.iter().any(|note| note.contains(expected)),
                "missing note containing {expected:?}: {notes:?}"
            );
        }
    }

    #[test]
    fn builds_config_with_lifecycle_scripts_and_rejects_duplicates() {
        let tmp = tempfile::tempdir().unwrap();
        let mut ir = sample_ir();
        ir.scripts = vec![
            LifecycleScript {
                event: LifecycleEvent::PreInstall,
                body: "echo pre_in\n".to_string(),
            },
            LifecycleScript {
                event: LifecycleEvent::PostInstall,
                body: "echo post_in\n".to_string(),
            },
            LifecycleScript {
                event: LifecycleEvent::PreUpgrade,
                body: "echo pre_up\n".to_string(),
            },
            LifecycleScript {
                event: LifecycleEvent::PostUpgrade,
                body: "echo post_up\n".to_string(),
            },
            LifecycleScript {
                event: LifecycleEvent::PreRemove,
                body: "echo pre_rm\n".to_string(),
            },
            LifecycleScript {
                event: LifecycleEvent::PostRemove,
                body: "echo post_rm\n".to_string(),
            },
        ];
        let (config, notes) =
            build_config(&ir, Path::new("/tmp/opencode/fake-rootfs"), tmp.path()).unwrap();
        let scripts = config.scripts.unwrap();
        assert!(scripts.preinstall.is_some());
        assert!(scripts.postinstall.is_some());
        assert!(scripts.preremove.is_some());
        assert!(scripts.postremove.is_some());
        assert!(notes.iter().any(|n| n.contains("RPM scriptlets")));

        ir.scripts.push(LifecycleScript {
            event: LifecycleEvent::PostInstall,
            body: "echo dup\n".to_string(),
        });
        let err = build_config(&ir, Path::new("/tmp/opencode/fake-rootfs"), tmp.path())
            .unwrap_err()
            .to_string();
        assert!(err.contains("duplicate lifecycle script"), "{err}");
    }

    #[test]
    fn emits_rpm_boolean_dependency_for_alternatives() {
        let group = DependencyGroup {
            alternatives: vec![
                Dependency {
                    name: "gtk3".to_string(),
                    source_name: "libgtk-3-0".to_string(),
                    constraint: None,
                },
                Dependency {
                    name: "gtk4".to_string(),
                    source_name: "libgtk-4-1".to_string(),
                    constraint: None,
                },
            ],
            raw: "libgtk-3-0 | libgtk-4-1".to_string(),
        };
        let mut notes = Vec::new();
        let expr = format_relation_group(&group, "Depends", &mut notes).unwrap();
        assert_eq!(expr, "(gtk3 or gtk4)");
        assert!(notes.iter().any(|n| n.contains("RPM 4.13+")));
    }

    #[test]
    fn reports_hardlinks_written_as_regular_files() {
        let mut ir = sample_ir();
        ir.files.push(ManifestEntry {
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
        });
        let tmp = tempfile::tempdir().unwrap();
        let (config, notes) =
            build_config(&ir, Path::new("/tmp/opencode/fake-rootfs"), tmp.path()).unwrap();
        assert_eq!(config.contents.len(), 3);
        assert!(
            notes
                .iter()
                .any(|note| note.contains("hard link `usr/bin/hello-hard`")),
            "{notes:?}"
        );
    }

    #[test]
    fn formats_rfc3339_timestamps() {
        assert_eq!(format_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_rfc3339(1_234_567_890), "2009-02-13T23:31:30Z");
    }
}

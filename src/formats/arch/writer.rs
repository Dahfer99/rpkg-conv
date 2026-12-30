//! Arch package writer that shells out to nFPM.
//!
//! nFPM reads a JSON config (JSON is valid YAML), packages a directory tree
//! into `.pkg.tar.zst`, and is invoked as a subprocess:
//! `nfpm package --packager archlinux --config <file> --target <output>`.
//!
//! This module turns a [`PackageIR`] + extracted rootfs into that nFPM config
//! and runs it. It never *executes* package maintainer scripts during
//! conversion; lifecycle scripts from the IR are written into nFPM script files
//! and embedded into the output package's `.INSTALL` by nFPM.
#![allow(dead_code)] // Some helpers are used by tests / future steps.

use std::fs;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, bail};
use serde::Serialize;

use crate::formats::deb::translate::to_arch_version;
use crate::ir::{Dependency, DependencyGroup, LifecycleEvent, LifecycleScript, PackageIR};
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
    /// `none` disables nFPM's semver validation so Debian versions can pass
    /// through unchanged (including `~` pre-release versions).
    version_schema: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    maintainer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    homepage: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    section: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    priority: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    license: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    depends: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    provides: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    conflicts: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    replaces: Vec<String>,
    /// Don't let nFPM treat `*`, `?`, `[` inside file names as glob patterns.
    disable_globbing: bool,
    /// Lifecycle script files for install/remove hooks (nFPM reads these paths).
    #[serde(skip_serializing_if = "Option::is_none")]
    scripts: Option<NfpmScripts>,
    /// Arch-specific upgrade hooks (nFPM maps these into `.INSTALL`).
    #[serde(skip_serializing_if = "Option::is_none")]
    archlinux: Option<NfpmArchLinux>,
    contents: Vec<NfpmContent>,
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

/// nFPM top-level lifecycle script paths.
#[derive(Debug, Serialize)]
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

/// Arch-specific nFPM options.
#[derive(Debug, Serialize)]
struct NfpmArchLinux {
    scripts: NfpmArchLinuxScripts,
}

/// Arch-only upgrade script paths supported by nFPM.
#[derive(Debug, Serialize)]
struct NfpmArchLinuxScripts {
    #[serde(skip_serializing_if = "Option::is_none")]
    preupgrade: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    postupgrade: Option<String>,
}

/// File metadata nFPM writes into the package tar headers.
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

/// Builds an Arch `.pkg.tar.zst` from the IR and extracted rootfs using nFPM.
///
/// Returns notes about things that could not be represented faithfully and
/// should be added to the conversion report (e.g. hard links flattened to
/// regular files, dropped `Breaks` entries).
pub fn write_arch_package(ir: &PackageIR, rootfs: &Path, output: &Path) -> Result<Vec<String>> {
    let work = tempfile::tempdir().context("failed to create temp directory for nFPM config")?;
    let (config, notes) = build_config(ir, rootfs, work.path())?;

    let config_path = work.path().join("nfpm.json");
    let json = serde_json::to_string_pretty(&config)
        .context("failed to serialize nFPM configuration to JSON")?;
    fs::write(&config_path, json)
        .with_context(|| format!("failed to write nFPM config {}", config_path.display()))?;

    // Run nFPM as a subprocess: `nfpm package --packager archlinux ...`.
    let result = Command::new("nfpm")
        .arg("package")
        .arg("--config")
        .arg(&config_path)
        .arg("--packager")
        .arg("archlinux")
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

/// Converts the IR into the serde-serializable nFPM config.
/// Kept separate from process execution so it can be unit-tested.
fn build_config(
    ir: &PackageIR,
    rootfs: &Path,
    work_dir: &Path,
) -> Result<(NfpmConfig, Vec<String>)> {
    let arch_version = to_arch_version(&ir.version)
        .context("cannot convert package version to Arch pkgver/pkgrel")?;

    let mut notes: Vec<String> = Vec::new();
    let (scripts, archlinux) = write_lifecycle_scripts(&ir.scripts, work_dir)?;

    // Relationship arrays: Arch dependency strings cannot express alternatives.
    // This writer cannot keep owners, so files become root's. That must never
    // create a setuid-root program.
    for entry in ir.files.iter().filter(|e| e.kind == EntryKind::File) {
        let setuid = entry.mode & 0o4000 != 0 && entry.uid != 0;
        let setgid = entry.mode & 0o2000 != 0 && entry.gid != 0;
        if setuid || setgid {
            bail!(
                "{} is setuid/setgid for a non-root owner; refusing to convert",
                entry.path
            );
        }
        if entry.uid != 0 || entry.gid != 0 {
            notes.push(format!("{}: non-root ownership (becomes root)", entry.path));
        }
    }

    if ir.scripts.iter().any(|s| {
        matches!(
            s.event,
            LifecycleEvent::PreRemoveOnUpgrade | LifecycleEvent::PostRemoveOnUpgrade
        )
    }) {
        notes.push(
            "RPM %preun/%postun also run on upgrade; Arch runs them only on removal".to_string(),
        );
    }

    // Arch has no Pre-Depends concept; merge them into Depends.
    let mut depends = Vec::new();
    if !ir.relations.pre_depends.is_empty() {
        let joined = ir
            .relations
            .pre_depends
            .iter()
            .map(|group| group.raw.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        notes.push(format!(
            "Pre-Depends: {joined} (merged into Arch Depends; Arch has no separate Pre-Depends field)"
        ));
        depends.extend(format_relation_list(
            &ir.relations.pre_depends,
            "Pre-Depends",
            &mut notes,
        )?);
    }
    depends.extend(format_relation_list(
        &ir.relations.depends,
        "Depends",
        &mut notes,
    )?);
    let provides = format_relation_list(&ir.relations.provides, "Provides", &mut notes)?;
    let conflicts = format_relation_list(&ir.relations.conflicts, "Conflicts", &mut notes)?;
    let replaces = format_relation_list(&ir.relations.replaces, "Replaces", &mut notes)?;

    // Arch has no separate Breaks field; report them as dropped.
    for group in &ir.relations.breaks {
        notes.push(format!(
            "Breaks: {} (Arch target has no separate Breaks field; not emitted)",
            group.raw
        ));
    }

    // Arch cannot express Recommends/Suggests; report them as dropped.
    for (field_name, groups) in [
        ("Recommends", &ir.relations.recommends),
        ("Suggests", &ir.relations.suggests),
    ] {
        if groups.is_empty() {
            continue;
        }
        let joined = groups
            .iter()
            .map(|group| group.raw.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        notes.push(format!(
            "{field_name}: {joined} (Arch target cannot express weak dependencies; not emitted)"
        ));
    }

    // Build one nFPM content entry per manifest row.
    let config_set: std::collections::BTreeSet<&str> = ir
        .config_files
        .iter()
        .map(|p| p.trim_start_matches('/').trim_start_matches("./"))
        .collect();
    let mut contents = Vec::with_capacity(ir.files.len());
    for entry in &ir.files {
        contents.push(make_content(
            entry,
            rootfs,
            config_set.contains(entry.path.as_str()),
            &mut notes,
        )?);
    }

    let config = NfpmConfig {
        name: ir.name.clone(),
        arch: ir.architecture.clone(),
        platform: "linux".to_string(),
        version: arch_version.pkgver,
        release: arch_version.pkgrel,
        epoch: arch_version.epoch.map(|epoch| epoch.to_string()),
        version_schema: "none".to_string(),
        maintainer: ir.maintainer.clone(),
        description: ir.description.clone(),
        homepage: ir.homepage.clone(),
        section: ir.section.clone(),
        priority: ir.priority.clone(),
        license: ir.license.clone(),
        depends,
        provides,
        conflicts,
        replaces,
        disable_globbing: true,
        scripts,
        archlinux,
        contents,
    };

    Ok((config, notes))
}

/// Writes each lifecycle script body to a file under `work_dir/scripts` and
/// returns the nFPM config fields pointing at those files.
fn write_lifecycle_scripts(
    scripts: &[LifecycleScript],
    work_dir: &Path,
) -> Result<(Option<NfpmScripts>, Option<NfpmArchLinux>)> {
    if scripts.is_empty() {
        return Ok((None, None));
    }

    let script_dir = work_dir.join("scripts");
    fs::create_dir_all(&script_dir)
        .with_context(|| format!("failed to create script directory {}", script_dir.display()))?;

    let mut preinstall = None;
    let mut postinstall = None;
    let mut preremove = None;
    let mut postremove = None;
    let mut preupgrade = None;
    let mut postupgrade = None;

    for script in scripts {
        let event_name = lifecycle_event_name(script.event);
        let path = script_dir.join(format!("{event_name}.sh"));
        fs::write(&path, &script.body)
            .with_context(|| format!("failed to write lifecycle script {event_name}"))?;
        let path_string = path
            .to_str()
            .with_context(|| format!("non-UTF-8 script path {}", path.display()))?
            .to_string();

        match script.event {
            LifecycleEvent::PreInstall => {
                set_script_slot(&mut preinstall, event_name, path_string)?
            }
            LifecycleEvent::PostInstall => {
                set_script_slot(&mut postinstall, event_name, path_string)?
            }
            LifecycleEvent::PreRemove => set_script_slot(&mut preremove, event_name, path_string)?,
            LifecycleEvent::PostRemove => {
                set_script_slot(&mut postremove, event_name, path_string)?
            }
            LifecycleEvent::PreUpgrade => {
                set_script_slot(&mut preupgrade, event_name, path_string)?
            }
            LifecycleEvent::PostUpgrade => {
                set_script_slot(&mut postupgrade, event_name, path_string)?
            }
            // Arch never runs the old package's removal hooks on upgrade;
            // the caller reports this.
            LifecycleEvent::PreRemoveOnUpgrade | LifecycleEvent::PostRemoveOnUpgrade => {}
        }
    }

    let scripts = if preinstall.is_some()
        || postinstall.is_some()
        || preremove.is_some()
        || postremove.is_some()
    {
        Some(NfpmScripts {
            preinstall,
            postinstall,
            preremove,
            postremove,
        })
    } else {
        None
    };

    let archlinux = if preupgrade.is_some() || postupgrade.is_some() {
        Some(NfpmArchLinux {
            scripts: NfpmArchLinuxScripts {
                preupgrade,
                postupgrade,
            },
        })
    } else {
        None
    };

    Ok((scripts, archlinux))
}

/// Stable filename/key stem for a lifecycle event.
fn lifecycle_event_name(event: LifecycleEvent) -> &'static str {
    match event {
        LifecycleEvent::PreInstall => "preinstall",
        LifecycleEvent::PostInstall => "postinstall",
        LifecycleEvent::PreRemove => "preremove",
        LifecycleEvent::PostRemove => "postremove",
        LifecycleEvent::PreUpgrade => "preupgrade",
        LifecycleEvent::PostUpgrade => "postupgrade",
        LifecycleEvent::PreRemoveOnUpgrade => "preremove-on-upgrade",
        LifecycleEvent::PostRemoveOnUpgrade => "postremove-on-upgrade",
    }
}

/// Stores one script path and rejects duplicate scripts for the same event.
fn set_script_slot(slot: &mut Option<String>, event_name: &str, path: String) -> Result<()> {
    if slot.replace(path).is_some() {
        bail!("duplicate lifecycle script for `{event_name}`");
    }
    Ok(())
}

/// Formats a list of relationship groups (commas in Debian) for nFPM.
fn format_relation_list(
    groups: &[DependencyGroup],
    field_name: &str,
    notes: &mut Vec<String>,
) -> Result<Vec<String>> {
    let mut out = Vec::with_capacity(groups.len());
    for group in groups {
        out.push(format_relation_group(group, field_name, notes)?);
    }
    Ok(out)
}

/// Formats one dependency group. Arch/pacman has no OR syntax, so if a group
/// has multiple alternatives, select the first and record the dropped choices.
fn format_relation_group(
    group: &DependencyGroup,
    field_name: &str,
    notes: &mut Vec<String>,
) -> Result<String> {
    if group.alternatives.is_empty() {
        bail!(
            "Arch {field_name} group {:?} has no alternatives",
            group.raw
        );
    }
    if group.alternatives.len() > 1 {
        let chosen = &group.alternatives[0].name;
        let all: Vec<&str> = group.alternatives.iter().map(|a| a.name.as_str()).collect();
        notes.push(format!(
            "alternative {field_name} {:?} reduced to {chosen:?} (from {}); \
             Arch pacman has no OR dependency syntax",
            group.raw,
            all.join(" | ")
        ));
    }
    format_dependency(&group.alternatives[0])
        .with_context(|| format!("cannot format {field_name} entry {:?}", group.raw))
}

/// Formats one dependency as `name`, `name>=version`, etc.
fn format_dependency(dependency: &Dependency) -> Result<String> {
    let mut out = dependency.name.clone();
    if let Some(constraint) = &dependency.constraint {
        // Validate the version is Arch-compatible and get epoch/pkgver/pkgrel.
        let arch_version = to_arch_version(&constraint.version)
            .with_context(|| format!("invalid constraint version {:?}", constraint.version.raw))?;
        out.push_str(constraint.op.as_str());
        if let Some(epoch) = arch_version.epoch {
            out.push_str(&epoch.to_string());
            out.push(':');
        }
        out.push_str(&arch_version.pkgver);
        // Only include `-revision` when Debian actually specified a revision;
        // don't invent a pkgrel suffix on dependency constraints.
        if let Some(revision) = &constraint.version.revision {
            out.push('-');
            out.push_str(revision);
        }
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
                kind: is_config.then_some("config"),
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
                 (nFPM Arch writer has no hard link content type)",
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

/// Formats a Unix timestamp in seconds as an RFC 3339 UTC string.
/// Example: `1234567890` -> `2009-02-13T23:31:30Z`.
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
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let day = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let month = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if month <= 2 { y + 1 } else { y };
    (year, month as u32, day as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{ConversionReport, PackageRelations, Version, VersionConstraint, VersionOp};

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
    fn formats_rfc3339_timestamps() {
        assert_eq!(format_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_rfc3339(1_234_567_890), "2009-02-13T23:31:30Z");
        assert_eq!(format_rfc3339(1_700_000_000), "2023-11-14T22:13:20Z");
    }

    #[test]
    fn formats_dependencies_with_constraints_and_epochs() {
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

        let dependency = Dependency {
            name: "zlib".to_string(),
            source_name: "zlib1g".to_string(),
            constraint: None,
        };
        assert_eq!(format_dependency(&dependency).unwrap(), "zlib");
    }

    #[test]
    fn reduces_dependency_alternatives_to_first_with_note() {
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
        let formatted = format_relation_group(&group, "Depends", &mut notes).unwrap();
        assert_eq!(formatted, "gtk3");
        assert!(
            notes
                .iter()
                .any(|n| n.contains("reduced to \"gtk3\"") && n.contains("gtk3 | gtk4")),
            "{notes:?}"
        );
    }

    #[test]
    fn builds_nfpm_config_from_ir() {
        let ir = sample_ir();
        let rootfs = Path::new("/tmp/opencode/fake-rootfs");
        let work = tempfile::tempdir().unwrap();
        let (config, notes) = build_config(&ir, rootfs, work.path()).unwrap();

        let value = serde_json::to_value(&config).unwrap();
        assert_eq!(value["name"], "hello");
        assert_eq!(value["arch"], "x86_64");
        assert_eq!(value["platform"], "linux");
        assert_eq!(value["version"], "2.3.4");
        assert_eq!(value["release"], "5");
        assert_eq!(value["epoch"], "1");
        assert_eq!(value["version_schema"], "none");
        assert_eq!(value["depends"][0], "glibc>=2.34");
        assert_eq!(value["disable_globbing"], true);

        let contents = value["contents"].as_array().unwrap();
        assert_eq!(contents.len(), 3);

        // File content entry with mode/mtime from the manifest.
        assert_eq!(contents[0]["dst"], "/usr/bin/hello");
        assert_eq!(
            contents[0]["src"],
            "/tmp/opencode/fake-rootfs/usr/bin/hello"
        );
        assert_eq!(contents[0]["file_info"]["mode"], 493); // 0o755
        assert_eq!(contents[0]["file_info"]["owner"], "root");
        assert_eq!(contents[0]["file_info"]["mtime"], "2009-02-13T23:31:30Z");

        // Directory entry.
        assert_eq!(contents[1]["dst"], "/usr/share/doc/hello");
        assert_eq!(contents[1]["type"], "dir");
        assert_eq!(contents[1]["file_info"]["mode"], 488); // 0o750

        // Symlink entry: src is the target string, no file_info.
        assert_eq!(contents[2]["dst"], "/usr/bin/hi");
        assert_eq!(contents[2]["type"], "symlink");
        assert_eq!(contents[2]["src"], "hello");
        assert!(contents[2].get("file_info").is_none());

        // Breaks are reported as dropped for Arch.
        assert_eq!(notes.len(), 1);
        assert!(notes[0].contains("Breaks: old-hello"), "{}", notes[0]);
    }

    #[test]
    fn reports_hardlinks_written_as_regular_files() {
        let mut ir = sample_ir();
        ir.relations.breaks.clear();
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

        let work = tempfile::tempdir().unwrap();
        let (config, notes) =
            build_config(&ir, Path::new("/tmp/opencode/fake-rootfs"), work.path()).unwrap();
        assert_eq!(config.contents.len(), 4);
        assert!(config.contents[3].file_info.is_some());
        assert_eq!(notes.len(), 1);
        assert!(
            notes[0].contains("hard link `usr/bin/hello-hard`"),
            "{}",
            notes[0]
        );
        assert!(notes[0].contains("regular file"), "{}", notes[0]);
    }

    #[test]
    fn builds_config_with_lifecycle_scripts() {
        let mut ir = sample_ir();
        ir.relations.breaks.clear();
        ir.scripts = vec![
            LifecycleScript {
                event: LifecycleEvent::PreInstall,
                body: "echo pre-install\n".to_string(),
            },
            LifecycleScript {
                event: LifecycleEvent::PostInstall,
                body: "echo post-install\n".to_string(),
            },
            LifecycleScript {
                event: LifecycleEvent::PreRemove,
                body: "echo pre-remove\n".to_string(),
            },
            LifecycleScript {
                event: LifecycleEvent::PostRemove,
                body: "echo post-remove\n".to_string(),
            },
            LifecycleScript {
                event: LifecycleEvent::PreUpgrade,
                body: "echo pre-upgrade\n".to_string(),
            },
            LifecycleScript {
                event: LifecycleEvent::PostUpgrade,
                body: "echo post-upgrade\n".to_string(),
            },
        ];

        let work = tempfile::tempdir().unwrap();
        let (config, notes) =
            build_config(&ir, Path::new("/tmp/opencode/fake-rootfs"), work.path()).unwrap();
        assert!(notes.is_empty());
        let value = serde_json::to_value(&config).unwrap();

        let preinstall = value["scripts"]["preinstall"].as_str().unwrap();
        let postinstall = value["scripts"]["postinstall"].as_str().unwrap();
        let preremove = value["scripts"]["preremove"].as_str().unwrap();
        let postremove = value["scripts"]["postremove"].as_str().unwrap();
        let preupgrade = value["archlinux"]["scripts"]["preupgrade"]
            .as_str()
            .unwrap();
        let postupgrade = value["archlinux"]["scripts"]["postupgrade"]
            .as_str()
            .unwrap();

        assert!(preinstall.ends_with("preinstall.sh"));
        assert!(postinstall.ends_with("postinstall.sh"));
        assert!(preremove.ends_with("preremove.sh"));
        assert!(postremove.ends_with("postremove.sh"));
        assert!(preupgrade.ends_with("preupgrade.sh"));
        assert!(postupgrade.ends_with("postupgrade.sh"));

        assert_eq!(
            fs::read_to_string(preinstall).unwrap(),
            "echo pre-install\n"
        );
        assert_eq!(
            fs::read_to_string(postupgrade).unwrap(),
            "echo post-upgrade\n"
        );
    }

    #[test]
    fn rejects_duplicate_lifecycle_event() {
        let mut ir = sample_ir();
        ir.relations.breaks.clear();
        ir.scripts = vec![
            LifecycleScript {
                event: LifecycleEvent::PostInstall,
                body: "echo one\n".to_string(),
            },
            LifecycleScript {
                event: LifecycleEvent::PostInstall,
                body: "echo two\n".to_string(),
            },
        ];

        let work = tempfile::tempdir().unwrap();
        let err = build_config(&ir, Path::new("/tmp/opencode/fake-rootfs"), work.path())
            .unwrap_err()
            .to_string();
        assert!(err.contains("duplicate lifecycle script"), "{err}");
    }
}

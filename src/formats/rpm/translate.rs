//! Translation from RPM metadata (`RpmMetadata`) into the normalized IR.
//!
//! Covers:
//! - RPM EVR parsing (`[epoch:]version-release`) -> [`Version`]
//! - architecture mapping (`noarch` -> `any`, `i386`/`i586`/`i686` -> `i686`)
//! - RPM relation flag decoding (`<`, `<=`, `=`, `>=`, `>`)
//! - filtering internal `rpmlib(...)`/`config(...)` requires and automatic
//!   self-provides
//! - reporting/rejecting rich (boolean) dependencies
//! - dependency-name mapping through the shared dependency map
//!   (Fedora/RPM name -> canonical capability -> target name)
//! - reporting of unmapped names, dropped metadata, and `~` versions
#![allow(dead_code)] // Wired into the conversion pipeline in upcoming steps.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, bail};

use crate::dependency::{DependencyMap, TranslateOptions};
use crate::formats::rpm::reader::{RpmMetadata, RpmRelation};
use crate::ir::{
    ConversionReport, Dependency, DependencyGroup, MappedDependency, PackageIR, PackageRelations,
    Version, VersionConstraint, VersionOp,
};
use crate::rootfs::ManifestEntry;

/// Default RPM source profile used by the built-in dependency map.
pub const DEFAULT_PROFILE: &str = "fedora-40";

/// RPM sense flag bits (from rpm's `rpmds.h`).
const RPMSENSE_LESS: u32 = 1 << 1;
const RPMSENSE_GREATER: u32 = 1 << 2;
const RPMSENSE_EQUAL: u32 = 1 << 3;
const RPMSENSE_SENSE_MASK: u32 = RPMSENSE_LESS | RPMSENSE_GREATER | RPMSENSE_EQUAL;

/// Translates RPM metadata + payload manifest into a [`PackageIR`].
pub fn translate_rpm(
    metadata: &RpmMetadata,
    manifest: Vec<ManifestEntry>,
    map: &DependencyMap,
    options: &TranslateOptions,
) -> Result<PackageIR> {
    let mut warnings: BTreeSet<String> = BTreeSet::new();
    let mut dropped: Vec<String> = Vec::new();
    let mut mapped: BTreeMap<String, String> = BTreeMap::new();
    let mut unmapped_hard: BTreeSet<String> = BTreeSet::new();

    let raw_version = format_rpm_version_raw(metadata);
    let version = parse_rpm_evr(&raw_version).with_context(|| {
        format!(
            "invalid RPM version {:?} for package {:?}",
            raw_version, metadata.name
        )
    })?;
    if raw_version.contains('~') {
        warnings.insert(format!(
            "version {:?} contains '~'; target package managers may sort pre-release \
             versions differently from RPM (kept as-is)",
            raw_version
        ));
    }

    let architecture = map_rpm_architecture(&metadata.arch).with_context(|| {
        format!(
            "cannot translate architecture {:?} for RPM package {:?}",
            metadata.arch, metadata.name
        )
    })?;

    if metadata.packager.is_none() {
        warnings.insert(
            "RPM package has no `Packager`; target maintainer field will be omitted".to_string(),
        );
    }
    let description =
        combine_description(metadata.summary.as_deref(), metadata.description.as_deref());
    if description.is_none() {
        warnings.insert(
            "RPM package has no `Summary`/`Description`; target description field will be omitted"
                .to_string(),
        );
    }

    let relations = PackageRelations {
        depends: translate_rpm_relations(
            &metadata.requires,
            "Requires",
            metadata,
            map,
            true,
            options,
            &mut mapped,
            &mut warnings,
            &mut unmapped_hard,
        )?,
        pre_depends: Vec::new(),
        recommends: translate_rpm_relations(
            &metadata.recommends,
            "Recommends",
            metadata,
            map,
            false,
            options,
            &mut mapped,
            &mut warnings,
            &mut unmapped_hard,
        )?,
        suggests: translate_rpm_relations(
            &metadata.suggests,
            "Suggests",
            metadata,
            map,
            false,
            options,
            &mut mapped,
            &mut warnings,
            &mut unmapped_hard,
        )?,
        conflicts: translate_rpm_relations(
            &metadata.conflicts,
            "Conflicts",
            metadata,
            map,
            false,
            options,
            &mut mapped,
            &mut warnings,
            &mut unmapped_hard,
        )?,
        breaks: Vec::new(),
        provides: translate_rpm_relations(
            &metadata.provides,
            "Provides",
            metadata,
            map,
            false,
            options,
            &mut mapped,
            &mut warnings,
            &mut unmapped_hard,
        )?,
        replaces: translate_rpm_relations(
            &metadata.obsoletes,
            "Obsoletes",
            metadata,
            map,
            false,
            options,
            &mut mapped,
            &mut warnings,
            &mut unmapped_hard,
        )?,
    };

    if !unmapped_hard.is_empty() {
        let names: Vec<String> = unmapped_hard.into_iter().collect();
        bail!(
            "unmapped RPM package name(s) in hard dependencies: {}. Add entries to \
             dependency-map.json for profile {:?} or pass --allow-unmapped to keep the \
             original names unchanged",
            names.join(", "),
            map.source_profile()
        );
    }

    if let Some(license) = &metadata.license {
        dropped.push(format!(
            "License: {license} (RPM metadata; not emitted by target writer)"
        ));
    }
    if let Some(group) = &metadata.group {
        dropped.push(format!(
            "Group: {group} (RPM group metadata; not emitted by target writer)"
        ));
    }

    dropped.extend(metadata.unpreserved.iter().cloned());

    let report = ConversionReport {
        warnings: warnings.into_iter().collect(),
        dropped,
        mapped_dependencies: mapped
            .into_iter()
            .map(|(from, to)| MappedDependency { from, to })
            .collect(),
    };

    Ok(PackageIR {
        source_format: "rpm".to_string(),
        name: metadata.name.clone(),
        version,
        architecture,
        description,
        maintainer: metadata.packager.clone(),
        homepage: metadata.url.clone(),
        section: None,
        priority: None,
        relations,
        scripts: Vec::new(),
        files: manifest,
        report,
    })
}

/// Builds the combined `[epoch:]version-release` string for the package.
fn format_rpm_version_raw(metadata: &RpmMetadata) -> String {
    let mut raw = String::new();
    if let Some(epoch) = metadata.epoch {
        raw.push_str(&epoch.to_string());
        raw.push(':');
    }
    raw.push_str(&metadata.version);
    if !metadata.release.is_empty() {
        raw.push('-');
        raw.push_str(&metadata.release);
    }
    raw
}

/// Parses an RPM EVR string `[epoch:]version[-release]`.
///
/// The epoch is before the first `:`, the release is after the last `-`.
/// Dependency constraints may omit the release (for example `2.34`).
pub fn parse_rpm_evr(raw: &str) -> Result<Version> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("version string is empty");
    }
    if trimmed.chars().any(char::is_whitespace) {
        bail!("version contains whitespace: {raw:?}");
    }

    let (epoch, rest) = if let Some((epoch_part, rest)) = trimmed.split_once(':') {
        if epoch_part.is_empty() || !epoch_part.chars().all(|c| c.is_ascii_digit()) {
            bail!("invalid epoch {epoch_part:?} in version {raw:?}");
        }
        let epoch: u32 = epoch_part
            .parse()
            .with_context(|| format!("epoch out of range in version {raw:?}"))?;
        (Some(epoch), rest)
    } else {
        (None, trimmed)
    };
    if rest.contains(':') {
        bail!("unexpected ':' in version {raw:?}");
    }

    if rest.matches('-').count() > 1 {
        bail!("unexpected '-' in RPM version/release in {raw:?}");
    }
    let (upstream, revision) = match rest.split_once('-') {
        Some((upstream, revision)) => {
            if revision.is_empty() {
                bail!("empty RPM release in version {raw:?}");
            }
            (upstream, Some(revision.to_string()))
        }
        None => (rest, None),
    };
    if upstream.is_empty() {
        bail!("empty RPM version in {raw:?}");
    }

    Ok(Version {
        epoch,
        upstream: upstream.to_string(),
        revision,
        raw: raw.to_string(),
    })
}

/// Maps RPM architecture names to canonical IR architecture names.
pub fn map_rpm_architecture(arch: &str) -> Result<String> {
    let mapped = match arch {
        "x86_64" => "x86_64",
        "aarch64" => "aarch64",
        "i386" | "i486" | "i586" | "i686" => "i686",
        "noarch" => "any",
        other => bail!(
            "unsupported RPM architecture {other:?} \
             (supported: x86_64, aarch64, i386/i586/i686, noarch)"
        ),
    };
    Ok(mapped.to_string())
}

/// Combines RPM `Summary` and `Description` into the IR description.
fn combine_description(summary: Option<&str>, description: Option<&str>) -> Option<String> {
    let summary = summary.map(str::trim).filter(|text| !text.is_empty());
    let description = description
        .map(|text| text.trim_end_matches(['\r', '\n']))
        .filter(|text| !text.trim().is_empty());
    match (summary, description) {
        (None, None) => None,
        (Some(summary), None) => Some(summary.to_string()),
        (None, Some(description)) => Some(description.to_string()),
        (Some(summary), Some(description)) => {
            let first_line = description.lines().next().unwrap_or("").trim();
            if first_line == summary {
                Some(description.to_string())
            } else {
                Some(format!("{summary}\n{description}"))
            }
        }
    }
}

/// Parses, maps, and translates one RPM relationship list.
#[allow(clippy::too_many_arguments)]
fn translate_rpm_relations(
    relations: &[RpmRelation],
    field_name: &str,
    metadata: &RpmMetadata,
    map: &DependencyMap,
    strict: bool,
    options: &TranslateOptions,
    mapped: &mut BTreeMap<String, String>,
    warnings: &mut BTreeSet<String>,
    unmapped_hard: &mut BTreeSet<String>,
) -> Result<Vec<DependencyGroup>> {
    let mut groups = Vec::new();
    for relation in relations {
        let name = relation.name.trim();
        if name.is_empty() {
            bail!("RPM `{field_name}` contains an empty capability name");
        }
        if is_internal_requirement(field_name, name) {
            continue;
        }
        if is_self_provide(field_name, name, metadata) {
            continue;
        }
        if is_rich_dependency(name) {
            bail!(
                "RPM `{field_name}` entry {name:?} is a rich/boolean dependency, \
                 which is not supported"
            );
        }

        let constraint = parse_rpm_constraint(relation)
            .with_context(|| format!("invalid RPM `{field_name}` entry {relation:?}"))?;
        let mut dependency = Dependency {
            name: name.to_string(),
            source_name: name.to_string(),
            constraint,
        };
        map_dependency(
            &mut dependency,
            field_name,
            map,
            strict,
            options,
            mapped,
            warnings,
            unmapped_hard,
        );
        // File paths and `lib.so()(64bit)`-style capabilities are not package
        // names; writing them would produce a broken target package. A strict
        // relation without `--allow-unmapped` already fails as unmapped.
        if !is_package_name(&dependency.name) && (!strict || options.allow_unmapped) {
            let kept = format!("unmapped RPM package name {name:?} in {field_name}");
            warnings.retain(|warning| !warning.starts_with(&kept));
            warnings.insert(format!(
                "dropped {field_name} {name:?}: not expressible as a package name"
            ));
            continue;
        }
        if let Some(constraint) = &dependency.constraint
            && constraint.version.raw.contains('~')
        {
            warnings.insert(format!(
                "version constraint {:?} in {field_name} contains '~'; target package \
                 managers may sort pre-release versions differently from RPM (kept as-is)",
                constraint.version.raw
            ));
        }
        groups.push(DependencyGroup {
            alternatives: vec![dependency],
            raw: format_rpm_relation_raw(relation),
        });
    }
    Ok(groups)
}

/// Returns true when `name` is usable as a package name in all target formats.
fn is_package_name(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+-._".contains(c))
}

/// Returns true for RPM-internal requirements that are not package deps.
fn is_internal_requirement(field_name: &str, name: &str) -> bool {
    field_name == "Requires" && (name.starts_with("rpmlib(") || name.starts_with("config("))
}

/// Returns true for automatic RPM self-provides such as `name = EVR` and
/// `name(x86-64) = EVR`.
fn is_self_provide(field_name: &str, name: &str, metadata: &RpmMetadata) -> bool {
    if field_name != "Provides" {
        return false;
    }
    if name == metadata.name {
        return true;
    }
    let Some(rest) = name.strip_prefix(&metadata.name) else {
        return false;
    };
    let Some(arch_part) = rest.strip_prefix('(').and_then(|s| s.strip_suffix(')')) else {
        return false;
    };
    if arch_part == metadata.arch || arch_part == metadata.arch.replace('_', "-") {
        return true;
    }
    // RPM canonicalizes the architecture suffix for some architectures, e.g.
    // `aarch64` packages provide `name(aarch-64)`.
    matches!(
        (metadata.arch.as_str(), arch_part),
        ("aarch64", "aarch-64") | ("i386" | "i486" | "i586" | "i686", "i686")
    )
}

/// Detects RPM rich/boolean dependency expressions (`(a or b)`, ...).
fn is_rich_dependency(name: &str) -> bool {
    let trimmed = name.trim_start();
    trimmed.starts_with('(') || trimmed.contains(" if ") || trimmed.contains(" unless ")
}

/// Decodes RPM sense flags and version into an IR constraint.
fn parse_rpm_constraint(relation: &RpmRelation) -> Result<Option<VersionConstraint>> {
    let version_text = relation.version.trim();
    if version_text.is_empty() {
        return Ok(None);
    }
    let sense = relation.flags & RPMSENSE_SENSE_MASK;
    let op = match sense {
        RPMSENSE_LESS => VersionOp::Lt,
        RPMSENSE_GREATER => VersionOp::Gt,
        RPMSENSE_EQUAL => VersionOp::Eq,
        sense if sense == (RPMSENSE_LESS | RPMSENSE_EQUAL) => VersionOp::Le,
        sense if sense == (RPMSENSE_GREATER | RPMSENSE_EQUAL) => VersionOp::Ge,
        _ => bail!(
            "unsupported RPM relation flags {:#x} for {:?} {:?}",
            relation.flags,
            relation.name,
            relation.version
        ),
    };
    let version = parse_rpm_evr(version_text).with_context(|| {
        format!(
            "invalid version {version_text:?} in RPM relation {:?}",
            relation.name
        )
    })?;
    Ok(Some(VersionConstraint { op, version }))
}

/// Reconstructs a human-readable RPM relation string for reports.
fn format_rpm_relation_raw(relation: &RpmRelation) -> String {
    let version = relation.version.trim();
    if version.is_empty() {
        return relation.name.trim().to_string();
    }
    let op = match relation.flags & RPMSENSE_SENSE_MASK {
        RPMSENSE_LESS => "<",
        RPMSENSE_GREATER => ">",
        RPMSENSE_EQUAL => "=",
        sense if sense == (RPMSENSE_LESS | RPMSENSE_EQUAL) => "<=",
        sense if sense == (RPMSENSE_GREATER | RPMSENSE_EQUAL) => ">=",
        _ => "?",
    };
    format!("{} {op} {version}", relation.name.trim())
}

/// Maps one dependency name through the dependency map and records the result.
#[allow(clippy::too_many_arguments)]
fn map_dependency(
    dependency: &mut Dependency,
    field_name: &str,
    map: &DependencyMap,
    strict: bool,
    options: &TranslateOptions,
    mapped: &mut BTreeMap<String, String>,
    warnings: &mut BTreeSet<String>,
    unmapped_hard: &mut BTreeSet<String>,
) {
    match map.resolve(&dependency.source_name) {
        Some(target_name) => {
            dependency.name = target_name.to_string();
            mapped
                .entry(dependency.source_name.clone())
                .or_insert_with(|| target_name.to_string());
        }
        None => {
            if strict && !options.allow_unmapped {
                unmapped_hard.insert(format!("{} (in {field_name})", dependency.source_name));
            } else {
                warnings.insert(format!(
                    "unmapped RPM package name {:?} in {field_name} kept unchanged",
                    dependency.source_name
                ));
            }
            dependency.name = dependency.source_name.clone();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rootfs::EntryKind;

    const TEST_MAP_JSON: &str = r#"{
        "profiles": {
            "test-rpm": {
                "glibc": "c-library",
                "zlib-ng-compat": "zlib"
            }
        },
        "targets": {
            "debian-bookworm": {
                "c-library": "libc6",
                "zlib": "zlib1g"
            },
            "archlinux": {
                "c-library": "glibc",
                "zlib": "zlib"
            }
        }
    }"#;

    fn test_map() -> DependencyMap {
        DependencyMap::from_json(TEST_MAP_JSON, "test-rpm", "debian-bookworm").unwrap()
    }

    fn sample_metadata() -> RpmMetadata {
        RpmMetadata {
            name: "hello".to_string(),
            epoch: Some(1),
            version: "2.3.4".to_string(),
            release: "5".to_string(),
            arch: "x86_64".to_string(),
            summary: Some("Greeting program".to_string()),
            description: Some("Greeting program\nA small test package.".to_string()),
            url: Some("https://example.com/hello".to_string()),
            packager: Some("Ada <ada@example.com>".to_string()),
            license: Some("MIT".to_string()),
            group: Some("Applications/System".to_string()),
            requires: vec![
                RpmRelation {
                    name: "glibc".to_string(),
                    flags: 12, // >=
                    version: "2.34".to_string(),
                },
                RpmRelation {
                    name: "rpmlib(FileDigests)".to_string(),
                    flags: 16_777_226,
                    version: "4.6.0-1".to_string(),
                },
                RpmRelation {
                    name: "config(hello)".to_string(),
                    flags: 16_777_226,
                    version: "1:2.3.4-5".to_string(),
                },
                RpmRelation {
                    name: "zlib-ng-compat".to_string(),
                    flags: 0,
                    version: String::new(),
                },
            ],
            provides: vec![
                RpmRelation {
                    name: "hello".to_string(),
                    flags: 8,
                    version: "1:2.3.4-5".to_string(),
                },
                RpmRelation {
                    name: "hello(x86-64)".to_string(),
                    flags: 8,
                    version: "1:2.3.4-5".to_string(),
                },
                RpmRelation {
                    name: "hello-virtual".to_string(),
                    flags: 0,
                    version: String::new(),
                },
            ],
            ..RpmMetadata::default()
        }
    }

    fn sample_manifest() -> Vec<ManifestEntry> {
        vec![ManifestEntry {
            path: "usr/bin/hello".to_string(),
            kind: EntryKind::File,
            mode: 0o755,
            uid: 0,
            gid: 0,
            owner: None,
            group: None,
            link_target: None,
            size: 21,
            mtime: 1_234_567_890,
        }]
    }

    #[test]
    fn parses_rpm_evr_versions() {
        let v = parse_rpm_evr("1:2.3.4-5").unwrap();
        assert_eq!(v.epoch, Some(1));
        assert_eq!(v.upstream, "2.3.4");
        assert_eq!(v.revision.as_deref(), Some("5"));
        assert_eq!(v.raw, "1:2.3.4-5");

        let v = parse_rpm_evr("2.34").unwrap();
        assert_eq!(v.epoch, None);
        assert_eq!(v.upstream, "2.34");
        assert_eq!(v.revision, None);

        let v = parse_rpm_evr("3.0.4-1.fc40").unwrap();
        assert_eq!(v.upstream, "3.0.4");
        assert_eq!(v.revision.as_deref(), Some("1.fc40"));

        // Upstream versions cannot contain '-'; more than one is malformed.
        let err = parse_rpm_evr("1.0-beta-2").unwrap_err().to_string();
        assert!(err.contains("unexpected '-'"), "{err}");
    }

    #[test]
    fn rejects_invalid_rpm_evr_strings() {
        assert!(parse_rpm_evr("").is_err());
        assert!(parse_rpm_evr("x:1.0-1").is_err());
        assert!(parse_rpm_evr("1.0-").is_err());
        assert!(parse_rpm_evr(":1.0-1").is_err());
        assert!(parse_rpm_evr("1.0:2-1").is_err());
        assert!(parse_rpm_evr("1.0 2-1").is_err());
        assert!(parse_rpm_evr("1.0-1-2").is_err());
        assert!(parse_rpm_evr("1.0--2").is_err());
    }

    #[test]
    fn maps_rpm_architectures() {
        assert_eq!(map_rpm_architecture("x86_64").unwrap(), "x86_64");
        assert_eq!(map_rpm_architecture("aarch64").unwrap(), "aarch64");
        assert_eq!(map_rpm_architecture("i686").unwrap(), "i686");
        assert_eq!(map_rpm_architecture("i386").unwrap(), "i686");
        assert_eq!(map_rpm_architecture("noarch").unwrap(), "any");

        let err = map_rpm_architecture("riscv64").unwrap_err().to_string();
        assert!(err.contains("unsupported RPM architecture"), "{err}");
    }

    #[test]
    fn decodes_relation_flags_and_filters_internal_entries() {
        let map = test_map();
        let mut metadata = sample_metadata();
        metadata.requires.push(RpmRelation {
            name: "zlib-ng-compat".to_string(),
            flags: 2, // <
            version: "2.0".to_string(),
        });
        metadata.requires.push(RpmRelation {
            name: "zlib-ng-compat".to_string(),
            flags: 4, // >
            version: "1.0".to_string(),
        });
        metadata.requires.push(RpmRelation {
            name: "zlib-ng-compat".to_string(),
            flags: 8, // =
            version: "1.0".to_string(),
        });
        metadata.requires.push(RpmRelation {
            name: "zlib-ng-compat".to_string(),
            flags: 10, // <=
            version: "3.0".to_string(),
        });
        metadata.requires.push(RpmRelation {
            name: "zlib-ng-compat".to_string(),
            flags: 12, // >=
            version: "0.5".to_string(),
        });

        let ir = translate_rpm(
            &metadata,
            sample_manifest(),
            &map,
            &TranslateOptions::default(),
        )
        .unwrap();

        // Internal rpmlib/config requires were filtered; self-provides dropped.
        assert_eq!(ir.relations.depends.len(), 7);
        assert_eq!(ir.relations.provides.len(), 1);
        assert_eq!(
            ir.relations.provides[0].alternatives[0].name,
            "hello-virtual"
        );

        let ops: Vec<VersionOp> = ir
            .relations
            .depends
            .iter()
            .skip(2)
            .map(|group| group.alternatives[0].constraint.as_ref().unwrap().op)
            .collect();
        assert_eq!(
            ops,
            vec![
                VersionOp::Lt,
                VersionOp::Gt,
                VersionOp::Eq,
                VersionOp::Le,
                VersionOp::Ge
            ]
        );
    }

    #[test]
    fn translates_rpm_metadata_and_reports_dropped_fields() {
        let map = test_map();
        let metadata = sample_metadata();
        let ir = translate_rpm(
            &metadata,
            sample_manifest(),
            &map,
            &TranslateOptions::default(),
        )
        .unwrap();

        assert_eq!(ir.source_format, "rpm");
        assert_eq!(ir.name, "hello");
        assert_eq!(ir.version.epoch, Some(1));
        assert_eq!(ir.version.upstream, "2.3.4");
        assert_eq!(ir.version.revision.as_deref(), Some("5"));
        assert_eq!(ir.architecture, "x86_64");
        assert_eq!(
            ir.description.as_deref(),
            Some("Greeting program\nA small test package.")
        );
        assert_eq!(ir.maintainer.as_deref(), Some("Ada <ada@example.com>"));
        assert_eq!(ir.homepage.as_deref(), Some("https://example.com/hello"));
        assert_eq!(ir.relations.depends.len(), 2);
        assert_eq!(ir.relations.depends[0].alternatives[0].name, "libc6");
        assert_eq!(ir.relations.depends[0].alternatives[0].source_name, "glibc");
        assert_eq!(ir.relations.depends[0].raw, "glibc >= 2.34");
        assert_eq!(ir.relations.depends[1].alternatives[0].name, "zlib1g");
        assert_eq!(
            ir.report.mapped_dependencies,
            vec![
                MappedDependency {
                    from: "glibc".to_string(),
                    to: "libc6".to_string()
                },
                MappedDependency {
                    from: "zlib-ng-compat".to_string(),
                    to: "zlib1g".to_string()
                }
            ]
        );
        assert!(
            ir.report
                .dropped
                .iter()
                .any(|item| item == "License: MIT (RPM metadata; not emitted by target writer)")
        );
        assert!(
            ir.report
                .dropped
                .iter()
                .any(|item| item.contains("Group: Applications/System"))
        );
    }

    #[test]
    fn combines_summary_and_description_when_needed() {
        assert_eq!(
            combine_description(Some("Summary"), Some("Body text")),
            Some("Summary\nBody text".to_string())
        );
        assert_eq!(
            combine_description(Some("Summary"), Some("Summary\nBody text")),
            Some("Summary\nBody text".to_string())
        );
        assert_eq!(
            combine_description(Some("Summary"), Some("Summary")),
            Some("Summary".to_string())
        );
        assert_eq!(
            combine_description(None, Some("Body")),
            Some("Body".to_string())
        );
        assert_eq!(
            combine_description(Some("Summary"), None),
            Some("Summary".to_string())
        );
        assert_eq!(combine_description(None, None), None);
    }

    #[test]
    fn fails_on_unmapped_hard_dependency_by_default_and_allows_with_option() {
        let map = test_map();
        let mut metadata = sample_metadata();
        metadata.requires.push(RpmRelation {
            name: "unknown-lib".to_string(),
            flags: 12,
            version: "1.0".to_string(),
        });

        let err = translate_rpm(
            &metadata,
            sample_manifest(),
            &map,
            &TranslateOptions::default(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("unmapped RPM package name"), "{err}");
        assert!(err.contains("unknown-lib"), "{err}");

        let ir = translate_rpm(
            &metadata,
            sample_manifest(),
            &map,
            &TranslateOptions {
                allow_unmapped: true,
            },
        )
        .unwrap();
        let dep = &ir.relations.depends[2].alternatives[0];
        assert_eq!(dep.source_name, "unknown-lib");
        assert_eq!(dep.name, "unknown-lib");
        assert!(
            ir.report
                .warnings
                .iter()
                .any(|w| w.contains("unknown-lib") && w.contains("kept unchanged"))
        );
    }

    #[test]
    fn maps_other_relations_leniently_and_warns_about_tilde_versions() {
        let map = test_map();
        let mut metadata = sample_metadata();
        metadata.requires.clear();
        metadata.conflicts = vec![RpmRelation {
            name: "old-hello".to_string(),
            flags: 0,
            version: String::new(),
        }];
        metadata.obsoletes = vec![RpmRelation {
            name: "old-hello".to_string(),
            flags: 0,
            version: String::new(),
        }];
        metadata.recommends = vec![RpmRelation {
            name: "zlib-ng-compat".to_string(),
            flags: 0,
            version: String::new(),
        }];
        metadata.suggests = vec![RpmRelation {
            name: "unknown-suggest".to_string(),
            flags: 0,
            version: String::new(),
        }];
        metadata.version = "1.0~rc1".to_string();

        let ir = translate_rpm(
            &metadata,
            sample_manifest(),
            &map,
            &TranslateOptions::default(),
        )
        .unwrap();
        assert_eq!(ir.relations.conflicts[0].alternatives[0].name, "old-hello");
        assert_eq!(ir.relations.replaces[0].alternatives[0].name, "old-hello");
        assert_eq!(ir.relations.recommends[0].alternatives[0].name, "zlib1g");
        assert_eq!(
            ir.relations.suggests[0].alternatives[0].name,
            "unknown-suggest"
        );
        assert!(
            ir.report
                .warnings
                .iter()
                .any(|w| w.contains("unknown-suggest") && w.contains("Suggests"))
        );
        assert!(
            ir.report
                .warnings
                .iter()
                .any(|w| w.contains("1.0~rc1") && w.contains("contains '~'"))
        );
    }

    #[test]
    fn never_emits_capabilities_as_package_names() {
        let mut metadata = sample_metadata();
        metadata.requires = ["/bin/sh", "libc.so.6()(64bit)"]
            .map(|name| RpmRelation {
                name: name.to_string(),
                flags: 0,
                version: String::new(),
            })
            .to_vec();
        let options = TranslateOptions {
            allow_unmapped: true,
        };
        let ir = translate_rpm(&metadata, sample_manifest(), &test_map(), &options).unwrap();
        assert!(ir.relations.depends.is_empty());
        assert!(ir.report.warnings.iter().any(|w| w.contains("/bin/sh")));
    }

    #[test]
    fn rejects_rich_dependencies() {
        let map = test_map();
        let mut metadata = sample_metadata();
        metadata.requires = vec![RpmRelation {
            name: "(glibc or musl)".to_string(),
            flags: 0,
            version: String::new(),
        }];
        let err = translate_rpm(
            &metadata,
            sample_manifest(),
            &map,
            &TranslateOptions::default(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("rich/boolean dependency"), "{err}");
        assert!(err.contains("(glibc or musl)"), "{err}");
    }

    #[test]
    fn rejects_unsupported_architecture_during_translation() {
        let map = test_map();
        let mut metadata = sample_metadata();
        metadata.arch = "riscv64".to_string();
        let err = translate_rpm(
            &metadata,
            sample_manifest(),
            &map,
            &TranslateOptions::default(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("cannot translate architecture"), "{err}");
    }
}

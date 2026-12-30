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
use crate::formats::rpm::reader::{RpmMetadata, RpmRelation, RpmScripts};
use crate::ir::{
    ConversionReport, Dependency, DependencyGroup, LifecycleEvent, LifecycleScript,
    MappedDependency, PackageIR, PackageRelations, Version, VersionConstraint, VersionOp,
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

    let license = metadata.license.clone();
    if let Some(group) = &metadata.group {
        dropped.push(format!(
            "Group: {group} (RPM group metadata; not emitted by target writer)"
        ));
    }

    dropped.extend(metadata.unpreserved.iter().cloned());

    let scripts = translate_rpm_scripts(&metadata.scripts, &mut warnings)?;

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
        license,
        relations,
        scripts,
        files: manifest,
        config_files: metadata.config_files.clone(),
        report,
    })
}

/// RPM-specific tools that may fail on non-RPM targets when run from scriptlets.
const RPM_ONLY_TOOLS: &[&str] = &[
    "rpm",
    "dnf",
    "yum",
    "alternatives",
    "update-alternatives",
    "restorecon",
    "semanage",
    "ldconfig",
];

/// Translates standard RPM scriptlets (`%pre`, `%post`, `%preun`, `%postun`)
/// into isolated IR [`LifecycleScript`] entries.
fn translate_rpm_scripts(
    scripts: &RpmScripts,
    warnings: &mut BTreeSet<String>,
) -> Result<Vec<LifecycleScript>> {
    if scripts.is_empty() {
        return Ok(Vec::new());
    }

    let mut out = Vec::new();
    let mut combined_for_scan = String::new();

    if let Some(body) = scripts.prein.as_deref() {
        let shell = detect_rpm_interpreter("%pre", scripts.prein_prog.as_deref(), body)?;
        combined_for_scan.push_str(body);
        combined_for_scan.push('\n');
        out.push(LifecycleScript {
            event: LifecycleEvent::PreInstall,
            body: wrap_rpm_scriptlet(shell, body, "1"),
        });
        out.push(LifecycleScript {
            event: LifecycleEvent::PreUpgrade,
            body: wrap_rpm_scriptlet(shell, body, "2"),
        });
    }
    if let Some(body) = scripts.postin.as_deref() {
        let shell = detect_rpm_interpreter("%post", scripts.postin_prog.as_deref(), body)?;
        combined_for_scan.push_str(body);
        combined_for_scan.push('\n');
        out.push(LifecycleScript {
            event: LifecycleEvent::PostInstall,
            body: wrap_rpm_scriptlet(shell, body, "1"),
        });
        out.push(LifecycleScript {
            event: LifecycleEvent::PostUpgrade,
            body: wrap_rpm_scriptlet(shell, body, "2"),
        });
    }
    if let Some(body) = scripts.preun.as_deref() {
        let shell = detect_rpm_interpreter("%preun", scripts.preun_prog.as_deref(), body)?;
        combined_for_scan.push_str(body);
        combined_for_scan.push('\n');
        out.push(LifecycleScript {
            event: LifecycleEvent::PreRemove,
            body: wrap_rpm_scriptlet(shell, body, "0"),
        });
        out.push(LifecycleScript {
            event: LifecycleEvent::PreRemoveOnUpgrade,
            body: wrap_rpm_scriptlet(shell, body, "1"),
        });
    }
    if let Some(body) = scripts.postun.as_deref() {
        let shell = detect_rpm_interpreter("%postun", scripts.postun_prog.as_deref(), body)?;
        combined_for_scan.push_str(body);
        combined_for_scan.push('\n');
        out.push(LifecycleScript {
            event: LifecycleEvent::PostRemove,
            body: wrap_rpm_scriptlet(shell, body, "0"),
        });
        out.push(LifecycleScript {
            event: LifecycleEvent::PostRemoveOnUpgrade,
            body: wrap_rpm_scriptlet(shell, body, "1"),
        });
    }

    warnings.insert(
        "RPM scriptlets were wrapped to run in an isolated shell; review generated scripts \
         because RPM and target install semantics differ"
            .to_string(),
    );

    let mut found_tools = Vec::new();
    for &tool in RPM_ONLY_TOOLS {
        if script_mentions_word(&combined_for_scan, tool) {
            found_tools.push(tool);
        }
    }
    if !found_tools.is_empty() {
        warnings.insert(format!(
            "RPM scriptlets reference RPM/system-specific tool(s): {}; these may fail on the \
             target distro",
            found_tools.join(", ")
        ));
    }

    Ok(out)
}

fn detect_rpm_interpreter(label: &str, prog: Option<&str>, body: &str) -> Result<&'static str> {
    let raw_prog = prog.map(str::trim).filter(|p| !p.is_empty()).or_else(|| {
        body.lines()
            .next()
            .and_then(|line| line.strip_prefix("#!"))
            .map(str::trim)
            .and_then(|line| line.split_whitespace().next())
    });

    match raw_prog {
        None | Some("/bin/sh" | "/usr/bin/sh" | "sh" | "/bin/dash" | "/usr/bin/dash" | "dash") => {
            Ok("/bin/sh")
        }
        Some("/bin/bash" | "/usr/bin/bash" | "bash") => Ok("/bin/bash"),
        Some(other) => bail!(
            "RPM {label} scriptlet uses unsupported interpreter {other:?} \
             (supported: sh, dash, bash)"
        ),
    }
}

fn wrap_rpm_scriptlet(shell: &str, body: &str, count_arg: &str) -> String {
    let delimiter = heredoc_delimiter(body);
    let normalized = if body.ends_with('\n') {
        body.to_string()
    } else {
        format!("{body}\n")
    };
    format!("{shell} -s -- {count_arg} <<'{delimiter}'\n{normalized}{delimiter}\n")
}

fn heredoc_delimiter(body: &str) -> String {
    let base = "__PKGCONV_RPM_SCRIPT__";
    if !body.lines().any(|line| line == base) {
        return base.to_string();
    }
    let mut counter = 1u32;
    loop {
        let candidate = format!("{base}_{counter}");
        if !body.lines().any(|line| line == candidate) {
            return candidate;
        }
        counter += 1;
    }
}

fn script_mentions_word(script: &str, word: &str) -> bool {
    for raw_line in script.lines() {
        let line = raw_line.trim_start();
        if line.starts_with('#') {
            continue;
        }
        for (start, _) in line.match_indices(word) {
            let before_ok = start == 0
                || !line[..start]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
            let end = start + word.len();
            let after_ok = end == line.len()
                || !line[end..]
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
            if before_ok && after_ok {
                return true;
            }
        }
    }
    false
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
        "armv7hl" | "armv7h" | "armv7l" => "armv7h",
        "riscv64" => "riscv64",
        "noarch" => "any",
        other => bail!(
            "unsupported RPM architecture {other:?} \
             (supported: x86_64, aarch64, i386/i586/i686, armv7hl, riscv64, noarch)"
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
    let mut seen: BTreeSet<(String, Option<String>)> = BTreeSet::new();
    let allow_soname_fallback = field_name != "Provides";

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
            if let Some(alts) = parse_simple_rich_or(name) {
                let mut alternatives = Vec::with_capacity(alts.len());
                for alt_name in alts {
                    let mut dep = Dependency {
                        name: alt_name.to_string(),
                        source_name: alt_name.to_string(),
                        constraint: None,
                    };
                    map_dependency(
                        &mut dep,
                        field_name,
                        map,
                        strict,
                        allow_soname_fallback,
                        options,
                        mapped,
                        warnings,
                        unmapped_hard,
                    );
                    if is_package_name(&dep.name) || (strict && !options.allow_unmapped) {
                        alternatives.push(dep);
                    }
                }
                if !alternatives.is_empty() {
                    groups.push(DependencyGroup {
                        alternatives,
                        raw: name.to_string(),
                    });
                    continue;
                }
            }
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
            allow_soname_fallback,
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

        let dedup_key = (
            dependency.name.clone(),
            dependency
                .constraint
                .as_ref()
                .map(|c| format!("{}{}", c.op.as_str(), c.version.raw)),
        );
        if !seen.insert(dedup_key) {
            continue;
        }

        groups.push(DependencyGroup {
            alternatives: vec![dependency],
            raw: format_rpm_relation_raw(relation),
        });
    }
    Ok(groups)
}

/// Extracts the base shared-library soname and optional symbol version from an
/// RPM library capability such as `libc.so.6(GLIBC_2.34)(64bit)` or
/// `libz.so.1()(64bit)`.
///
/// Returns `(soname, symbol_version)` where `symbol_version` is `Some(...)`
/// when a non-empty symbol version tag like `GLIBC_2.34` was stripped.
fn parse_rpm_soname(name: &str) -> Option<(&str, Option<&str>)> {
    let trimmed = name.trim();
    // Strip trailing `(64bit)` architecture qualifier if present.
    let without_bits = trimmed.strip_suffix("(64bit)").unwrap_or(trimmed);

    // Strip a trailing `(SYMBOL_VER)` or `()` qualifier if present.
    let (base, symbol_version) = if let Some(open) = without_bits.rfind('(') {
        let inner = without_bits[open + 1..].strip_suffix(')')?;
        let sym = if inner.is_empty() { None } else { Some(inner) };
        (&without_bits[..open], sym)
    } else {
        (without_bits, None)
    };

    if !(base.contains(".so.") || base.ends_with(".so")) {
        return None;
    }
    if !base.starts_with(|c: char| c.is_ascii_alphanumeric())
        || base.contains('/')
        || base.chars().any(char::is_whitespace)
    {
        return None;
    }
    Some((base, symbol_version))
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

/// Parses a simple top-level RPM boolean OR expression such as `(glibc or musl)`
/// into its alternative names. Returns `None` for nested or complex expressions
/// (`if`, `unless`, `and`, version operators inside the expression).
fn parse_simple_rich_or(expr: &str) -> Option<Vec<&str>> {
    let inner = expr.trim().strip_prefix('(')?.strip_suffix(')')?.trim();
    if inner.is_empty()
        || inner.contains('(')
        || inner.contains(')')
        || inner.contains(" and ")
        || inner.contains(" if ")
        || inner.contains(" unless ")
    {
        return None;
    }
    let parts: Vec<&str> = inner.split(" or ").map(str::trim).collect();
    if parts.len() < 2 || parts.iter().any(|p| p.is_empty() || p.contains(' ')) {
        return None;
    }
    Some(parts)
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
    allow_soname_fallback: bool,
    options: &TranslateOptions,
    mapped: &mut BTreeMap<String, String>,
    warnings: &mut BTreeSet<String>,
    unmapped_hard: &mut BTreeSet<String>,
) {
    if let Some(target_name) = map.resolve(&dependency.source_name) {
        dependency.name = target_name.to_string();
        mapped
            .entry(dependency.source_name.clone())
            .or_insert_with(|| target_name.to_string());
        return;
    }

    if allow_soname_fallback
        && let Some((soname, symbol_version)) = parse_rpm_soname(&dependency.source_name)
        && let Some(target_name) = map.resolve(soname)
    {
        dependency.name = target_name.to_string();
        mapped
            .entry(dependency.source_name.clone())
            .or_insert_with(|| target_name.to_string());
        if let Some(sym) = symbol_version {
            warnings.insert(format!(
                "RPM symbol version {sym:?} in {:?} ({field_name}) mapped to {target_name:?} \
                 without enforcing the symbol version",
                dependency.source_name
            ));
        }
        return;
    }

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
        assert_eq!(map_rpm_architecture("armv7hl").unwrap(), "armv7h");
        assert_eq!(map_rpm_architecture("riscv64").unwrap(), "riscv64");
        assert_eq!(map_rpm_architecture("noarch").unwrap(), "any");

        let err = map_rpm_architecture("sparc64").unwrap_err().to_string();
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
        assert_eq!(ir.license.as_deref(), Some("MIT"));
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
        metadata.requires = [
            "/usr/bin/nonexistent-tool",
            "libmystery-vendor.so.9()(64bit)",
        ]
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
        assert!(
            ir.report
                .warnings
                .iter()
                .any(|w| w.contains("/usr/bin/nonexistent-tool"))
        );
        assert!(
            ir.report
                .warnings
                .iter()
                .any(|w| w.contains("libmystery-vendor.so.9()(64bit)"))
        );
    }

    #[test]
    fn resolves_builtin_rpm_sonames_and_file_paths_and_deduplicates() {
        let map = DependencyMap::builtin(DEFAULT_PROFILE, "debian-bookworm").unwrap();
        let mut metadata = sample_metadata();
        metadata.requires = [
            "libc.so.6()(64bit)",
            "libc.so.6(GLIBC_2.34)(64bit)",
            "libm.so.6(GLIBC_2.2.5)(64bit)",
            "libpthread.so.0()(64bit)",
            "rtld(GNU_HASH)",
            "libz.so.1()(64bit)",
            "/bin/sh",
        ]
        .map(|name| RpmRelation {
            name: name.to_string(),
            flags: 0,
            version: String::new(),
        })
        .to_vec();
        metadata.provides = vec![RpmRelation {
            name: "libz.so.1()(64bit)".to_string(),
            flags: 0,
            version: String::new(),
        }];

        let ir = translate_rpm(
            &metadata,
            sample_manifest(),
            &map,
            &TranslateOptions::default(),
        )
        .unwrap();

        let deps: Vec<&str> = ir
            .relations
            .depends
            .iter()
            .map(|g| g.alternatives[0].name.as_str())
            .collect();
        assert_eq!(deps, vec!["libc6", "zlib1g", "dash"]);
        assert!(
            ir.report
                .warnings
                .iter()
                .any(|w| w.contains("GLIBC_2.34") && w.contains("without enforcing"))
        );
        // Provides should not resolve sonames through the fallback.
        assert!(ir.relations.provides.is_empty());
    }

    #[test]
    fn parses_rpm_soname_capabilities() {
        assert_eq!(
            parse_rpm_soname("libc.so.6()(64bit)"),
            Some(("libc.so.6", None))
        );
        assert_eq!(
            parse_rpm_soname("libc.so.6(GLIBC_2.34)(64bit)"),
            Some(("libc.so.6", Some("GLIBC_2.34")))
        );
        assert_eq!(
            parse_rpm_soname("libstdc++.so.6(GLIBCXX_3.4.29)"),
            Some(("libstdc++.so.6", Some("GLIBCXX_3.4.29")))
        );
        assert_eq!(parse_rpm_soname("libz.so.1"), Some(("libz.so.1", None)));
        assert_eq!(parse_rpm_soname("/bin/sh"), None);
        assert_eq!(parse_rpm_soname("glibc"), None);
        assert_eq!(parse_rpm_soname("rpmlib(FileDigests)"), None);
    }

    #[test]
    fn parses_simple_rich_or_and_rejects_complex_rich_dependencies() {
        let map = test_map();
        let mut metadata = sample_metadata();
        metadata.requires = vec![RpmRelation {
            name: "(glibc or zlib-ng-compat)".to_string(),
            flags: 0,
            version: String::new(),
        }];
        let ir = translate_rpm(
            &metadata,
            sample_manifest(),
            &map,
            &TranslateOptions::default(),
        )
        .unwrap();
        let alts: Vec<&str> = ir.relations.depends[0]
            .alternatives
            .iter()
            .map(|a| a.name.as_str())
            .collect();
        assert_eq!(alts, vec!["libc6", "zlib1g"]);

        metadata.requires = vec![RpmRelation {
            name: "(glibc if bash)".to_string(),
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
    }

    #[test]
    fn rejects_unsupported_architecture_during_translation() {
        let map = test_map();
        let mut metadata = sample_metadata();
        metadata.arch = "sparc64".to_string();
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

    #[test]
    fn translates_rpm_scriptlets_and_rejects_unsupported_interpreter() {
        let map = test_map();
        let mut metadata = sample_metadata();
        metadata.scripts = RpmScripts {
            prein: Some("echo pre:$1\n".to_string()),
            postin: Some("rpm -q hello; echo post:$1\n".to_string()),
            postin_prog: Some("/bin/bash".to_string()),
            preun: Some("echo preun:$1\n".to_string()),
            postun: Some("echo postun:$1\n".to_string()),
            ..RpmScripts::default()
        };

        let ir = translate_rpm(
            &metadata,
            sample_manifest(),
            &map,
            &TranslateOptions::default(),
        )
        .unwrap();

        let events: Vec<LifecycleEvent> = ir.scripts.iter().map(|s| s.event).collect();
        assert_eq!(
            events,
            vec![
                LifecycleEvent::PreInstall,
                LifecycleEvent::PreUpgrade,
                LifecycleEvent::PostInstall,
                LifecycleEvent::PostUpgrade,
                LifecycleEvent::PreRemove,
                LifecycleEvent::PreRemoveOnUpgrade,
                LifecycleEvent::PostRemove,
                LifecycleEvent::PostRemoveOnUpgrade,
            ]
        );
        assert!(ir.scripts[0].body.contains("/bin/sh -s -- 1"));
        assert!(ir.scripts[1].body.contains("/bin/sh -s -- 2"));
        assert!(ir.scripts[2].body.contains("/bin/bash -s -- 1"));
        assert!(ir.scripts[3].body.contains("/bin/bash -s -- 2"));
        assert!(ir.scripts[4].body.contains("/bin/sh -s -- 0"));
        assert!(ir.scripts[5].body.contains("/bin/sh -s -- 1"));
        assert!(ir.scripts[6].body.contains("/bin/sh -s -- 0"));
        assert!(ir.scripts[7].body.contains("/bin/sh -s -- 1"));
        assert!(
            ir.report
                .warnings
                .iter()
                .any(|w| w.contains("RPM/system-specific") && w.contains("rpm"))
        );

        let mut bad = sample_metadata();
        bad.scripts.postin = Some("print('hi')\n".to_string());
        bad.scripts.postin_prog = Some("<lua>".to_string());
        let err = translate_rpm(&bad, sample_manifest(), &map, &TranslateOptions::default())
            .unwrap_err()
            .to_string();
        assert!(err.contains("unsupported interpreter"), "{err}");
    }
}

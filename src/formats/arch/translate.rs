//! Translation from Arch metadata (`ArchPkginfo`) into the normalized IR.
//!
//! Covers:
//! - Arch version parsing (`[epoch:]pkgver-pkgrel` -> [`Version`])
//! - architecture validation (`x86_64`, `aarch64`, `i686`, `any`)
//! - dependency parsing (`name`, `name>=version`, `name=version`, ...)
//! - dependency-name mapping through the shared dependency map
//!   (Arch name -> canonical capability -> Debian name)
//! - reporting of unmapped names, optdepends descriptions, build-time
//!   dependencies, licenses, and backup files
#![allow(dead_code)] // Wired into the conversion pipeline in upcoming steps.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, bail};

use crate::dependency::{DependencyMap, TranslateOptions};
use crate::formats::arch::reader::ArchPkginfo;
use crate::ir::{
    ConversionReport, Dependency, DependencyGroup, LifecycleEvent, LifecycleScript,
    MappedDependency, PackageIR, PackageRelations, Version, VersionConstraint, VersionOp,
};
use crate::rootfs::ManifestEntry;

/// Default Arch source profile used by the built-in dependency map.
pub const DEFAULT_PROFILE: &str = "archlinux";
/// Default Debian target used by the built-in dependency map.
pub const DEFAULT_TARGET: &str = "debian-bookworm";

/// Translates Arch metadata + optional `.INSTALL` script + payload manifest
/// into a [`PackageIR`].
pub fn translate_arch(
    pkginfo: &ArchPkginfo,
    install_script: Option<&str>,
    manifest: Vec<ManifestEntry>,
    map: &DependencyMap,
    options: &TranslateOptions,
) -> Result<PackageIR> {
    let mut warnings: BTreeSet<String> = BTreeSet::new();
    let mut dropped: Vec<String> = Vec::new();
    let mut mapped: BTreeMap<String, String> = BTreeMap::new();
    let mut unmapped_hard: BTreeSet<String> = BTreeSet::new();

    let version = parse_arch_version(&pkginfo.pkgver)
        .with_context(|| format!("invalid Arch version {:?}", pkginfo.pkgver))?;
    if pkginfo.pkgver.contains('~') {
        warnings.insert(format!(
            "version {:?} contains '~'; Debian sorts pre-release versions differently from \
             pacman (kept as-is)",
            pkginfo.pkgver
        ));
    }

    let architecture = map_arch_architecture(&pkginfo.arch).with_context(|| {
        format!(
            "cannot translate architecture {:?} for Arch package {:?}",
            pkginfo.arch, pkginfo.pkgname
        )
    })?;

    if pkginfo.packager.is_none() {
        warnings.insert(
            "Arch package has no `packager`; Debian Maintainer field will be omitted".to_string(),
        );
    }
    if pkginfo.pkgdesc.is_none() {
        warnings.insert(
            "Arch package has no `pkgdesc`; Debian Description field will be omitted".to_string(),
        );
    }

    let relations = PackageRelations {
        depends: translate_arch_field(
            &pkginfo.depends,
            "depend",
            map,
            true,
            options,
            &mut mapped,
            &mut warnings,
            &mut unmapped_hard,
        )?,
        pre_depends: Vec::new(),
        recommends: Vec::new(),
        suggests: translate_optdepends(
            &pkginfo.optdepends,
            map,
            options,
            &mut mapped,
            &mut warnings,
        )?,
        conflicts: translate_arch_field(
            &pkginfo.conflicts,
            "conflict",
            map,
            false,
            options,
            &mut mapped,
            &mut warnings,
            &mut unmapped_hard,
        )?,
        breaks: Vec::new(),
        provides: translate_arch_field(
            &pkginfo.provides,
            "provides",
            map,
            false,
            options,
            &mut mapped,
            &mut warnings,
            &mut unmapped_hard,
        )?,
        replaces: translate_arch_field(
            &pkginfo.replaces,
            "replaces",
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
            "unmapped Arch package name(s) in hard dependencies: {}. Add entries to \
             dependency-map.json for profile {:?} or pass --allow-unmapped to keep the original \
             names unchanged",
            names.join(", "),
            map.source_profile()
        );
    }

    let license = (!pkginfo.licenses.is_empty()).then(|| pkginfo.licenses.join(", "));
    if !pkginfo.makedepends.is_empty() {
        dropped.push(format!(
            "makedepend: {} (build-time only; not emitted in .deb)",
            pkginfo.makedepends.join(", ")
        ));
    }
    if !pkginfo.checkdepends.is_empty() {
        dropped.push(format!(
            "checkdepend: {} (test-time only; not emitted in .deb)",
            pkginfo.checkdepends.join(", ")
        ));
    }
    let config_files: Vec<String> = pkginfo
        .backup
        .iter()
        .map(|p| {
            p.trim_start_matches('/')
                .trim_start_matches("./")
                .to_string()
        })
        .filter(|p| manifest.iter().any(|entry| entry.path == *p))
        .collect();

    let scripts = match install_script {
        Some(body) => translate_arch_install_script(body, &mut warnings),
        None => Vec::new(),
    };

    let report = ConversionReport {
        warnings: warnings.into_iter().collect(),
        dropped,
        mapped_dependencies: mapped
            .into_iter()
            .map(|(from, to)| MappedDependency { from, to })
            .collect(),
    };

    Ok(PackageIR {
        source_format: "arch".to_string(),
        name: pkginfo.pkgname.clone(),
        version,
        architecture,
        description: pkginfo.pkgdesc.clone(),
        maintainer: pkginfo.packager.clone(),
        homepage: pkginfo.url.clone(),
        section: None,
        priority: None,
        license,
        relations,
        scripts,
        files: manifest,
        config_files,
        report,
    })
}

/// Arch-only tools that may fail on Debian when invoked from `.INSTALL`.
const ARCH_ONLY_TOOLS: &[&str] = &[
    "pacman",
    "vercmp",
    "mkinitcpio",
    "pacman-key",
    "archlinux-java",
    "pkgctl",
    "makepkg",
];

/// Parses an Arch `.INSTALL` script for lifecycle hook definitions and wraps
/// each present hook in an isolated `/bin/bash -s -- "$@"` heredoc invocation.
fn translate_arch_install_script(
    script_body: &str,
    warnings: &mut BTreeSet<String>,
) -> Vec<LifecycleScript> {
    const HOOKS: &[(&str, LifecycleEvent)] = &[
        ("pre_install", LifecycleEvent::PreInstall),
        ("post_install", LifecycleEvent::PostInstall),
        ("pre_upgrade", LifecycleEvent::PreUpgrade),
        ("post_upgrade", LifecycleEvent::PostUpgrade),
        ("pre_remove", LifecycleEvent::PreRemove),
        ("post_remove", LifecycleEvent::PostRemove),
    ];

    let mut scripts = Vec::new();
    let delimiter = heredoc_delimiter(script_body);
    let normalized_body = if script_body.ends_with('\n') {
        script_body.to_string()
    } else {
        format!("{script_body}\n")
    };

    for &(hook_name, event) in HOOKS {
        if defines_shell_function(script_body, hook_name) {
            let body = format!(
                "/bin/bash -s -- \"$@\" <<'{delimiter}'\n{normalized_body}{hook_name} \"$@\"\n{delimiter}\n"
            );
            scripts.push(LifecycleScript { event, body });
        }
    }

    if scripts.is_empty() {
        warnings.insert(
            "Arch `.INSTALL` script defines no recognized lifecycle hook functions \
             (pre_install/post_install/pre_upgrade/post_upgrade/pre_remove/post_remove); \
             no maintainer scripts generated"
                .to_string(),
        );
        return scripts;
    }

    warnings.insert(
        "Arch `.INSTALL` lifecycle hooks were wrapped to run via /bin/bash; review generated \
         maintainer scripts because Arch and Debian install semantics differ"
            .to_string(),
    );
    warnings.insert(
        "Debian `purge` does not invoke any Arch `.INSTALL` hook (Arch has no purge step)"
            .to_string(),
    );

    let mut found_arch_tools = Vec::new();
    for &tool in ARCH_ONLY_TOOLS {
        if script_mentions_word(script_body, tool) {
            found_arch_tools.push(tool);
        }
    }
    if !found_arch_tools.is_empty() {
        warnings.insert(format!(
            "Arch `.INSTALL` script references Arch-specific tool(s): {}; these may fail on \
             Debian",
            found_arch_tools.join(", ")
        ));
    }

    scripts
}

/// Returns true if `script` appears to define a shell function named `name`
/// (supports `name() { ... }` and `function name ...`).
fn defines_shell_function(script: &str, name: &str) -> bool {
    for raw_line in script.lines() {
        let line = raw_line.trim_start();
        if line.starts_with('#') {
            continue;
        }
        let candidate = line.strip_prefix("function").and_then(|rest| {
            if rest.starts_with(|c: char| c.is_ascii_whitespace()) {
                Some(rest.trim_start())
            } else {
                None
            }
        });
        if let Some(rest) = candidate
            && let Some(after) = rest.strip_prefix(name)
            && (after.is_empty()
                || after.starts_with(|c: char| c.is_ascii_whitespace() || c == '(' || c == '{'))
        {
            return true;
        }
        if let Some(after) = line.strip_prefix(name) {
            let after = after.trim_start();
            if let Some(paren) = after.strip_prefix('(')
                && paren.trim_start().starts_with(')')
            {
                return true;
            }
        }
    }
    false
}

/// Returns a heredoc delimiter that does not appear as a line in `body`.
fn heredoc_delimiter(body: &str) -> String {
    let base = "__PKGCONV_ARCH_INSTALL__";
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

/// Checks whether a non-comment line mentions `word` as a standalone token.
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

/// Parses an Arch version string `[epoch:]pkgver-pkgrel`.
///
/// `pkgver` must not contain hyphens; the revision (pkgrel) is optional for
/// dependency versions such as `glibc>=2.34`.
pub fn parse_arch_version(raw: &str) -> Result<Version> {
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

    let (upstream, revision) = match rest.rsplit_once('-') {
        Some((upstream, revision)) => {
            if revision.is_empty() {
                bail!("empty pkgrel in version {raw:?}");
            }
            (upstream, Some(revision.to_string()))
        }
        None => (rest, None),
    };

    if upstream.is_empty() {
        bail!("empty pkgver in version {raw:?}");
    }
    if upstream.contains('-') {
        bail!("invalid '-' in Arch pkgver in version {raw:?}");
    }

    Ok(Version {
        epoch,
        upstream: upstream.to_string(),
        revision,
        raw: raw.to_string(),
    })
}

/// Validates an Arch architecture name against the canonical IR set.
pub fn map_arch_architecture(arch: &str) -> Result<String> {
    match arch {
        // The IR uses Arch-style canonical names; the .deb writer maps these
        // to Debian names (x86_64 -> amd64, armv7h -> armhf, any -> all, ...).
        "x86_64" | "aarch64" | "i686" | "armv7h" | "riscv64" | "any" => Ok(arch.to_string()),
        other => {
            bail!(
                "unsupported Arch architecture {other:?} \
                 (supported: x86_64, aarch64, i686, armv7h, riscv64, any)"
            )
        }
    }
}

/// Parses one Arch dependency expression such as `glibc>=2.34`,
/// `zlib`, or `foo=1:2.0-1`. Arch has no `|` alternatives.
pub fn parse_arch_dependency(raw: &str) -> Result<Dependency> {
    let raw = raw.trim();
    if raw.is_empty() {
        bail!("empty Arch dependency");
    }
    if raw.chars().any(char::is_whitespace) {
        bail!("unexpected whitespace in Arch dependency {raw:?}");
    }
    if raw.contains('|') || raw.contains(',') {
        bail!("unsupported dependency syntax in Arch dependency {raw:?}");
    }

    let op_pos = raw.find(['<', '>', '=']);
    let (name, constraint) = match op_pos {
        None => (raw, None),
        Some(pos) => {
            let name = &raw[..pos];
            let rest = &raw[pos..];
            let (op, version_text) = if rest.starts_with("==") {
                bail!("unsupported operator `==` in Arch dependency {raw:?} (use `=`)")
            } else if rest.starts_with("<<") {
                bail!("unsupported operator `<<` in Arch dependency {raw:?} (use `<`)")
            } else if rest.starts_with(">>") {
                bail!("unsupported operator `>>` in Arch dependency {raw:?} (use `>`)")
            } else if let Some(rest) = rest.strip_prefix("<=") {
                (VersionOp::Le, rest)
            } else if let Some(rest) = rest.strip_prefix(">=") {
                (VersionOp::Ge, rest)
            } else if let Some(rest) = rest.strip_prefix('<') {
                (VersionOp::Lt, rest)
            } else if let Some(rest) = rest.strip_prefix('>') {
                (VersionOp::Gt, rest)
            } else if let Some(rest) = rest.strip_prefix('=') {
                (VersionOp::Eq, rest)
            } else {
                bail!("unsupported version operator in Arch dependency {raw:?}");
            };

            if version_text.is_empty() {
                bail!("missing version after operator in Arch dependency {raw:?}");
            }
            if version_text.contains(['<', '>', '=']) {
                bail!("unexpected operator character in version of Arch dependency {raw:?}");
            }
            let version = parse_arch_version(version_text).with_context(|| {
                format!("invalid version constraint in Arch dependency {raw:?}")
            })?;
            (name, Some(VersionConstraint { op, version }))
        }
    };

    if name.is_empty() {
        bail!("empty package name in Arch dependency {raw:?}");
    }

    Ok(Dependency {
        name: name.to_string(),
        source_name: name.to_string(),
        constraint,
    })
}

/// Parses, maps, and translates one list of Arch relationship values.
#[allow(clippy::too_many_arguments)]
fn translate_arch_field(
    raw_values: &[String],
    field_name: &str,
    map: &DependencyMap,
    strict: bool,
    options: &TranslateOptions,
    mapped: &mut BTreeMap<String, String>,
    warnings: &mut BTreeSet<String>,
    unmapped_hard: &mut BTreeSet<String>,
) -> Result<Vec<DependencyGroup>> {
    let mut groups = Vec::with_capacity(raw_values.len());
    for raw in raw_values {
        let mut dependency = parse_arch_dependency(raw)
            .with_context(|| format!("failed to parse Arch `{field_name}` entry {raw:?}"))?;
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
        if let Some(constraint) = &dependency.constraint
            && constraint.version.raw.contains('~')
        {
            warnings.insert(format!(
                "version constraint {:?} in {field_name} contains '~'; Debian sorts pre-release \
                 versions differently from pacman (kept as-is)",
                constraint.version.raw
            ));
        }
        groups.push(DependencyGroup {
            alternatives: vec![dependency],
            raw: raw.clone(),
        });
    }
    Ok(groups)
}

/// Translates Arch `optdepend` entries to Debian `Suggests` entries.
///
/// Arch's `name: description` syntax keeps the description only in the
/// optional-dependency field, which Debian `Suggests` cannot carry; the
/// description is dropped with a warning.
fn translate_optdepends(
    raw_values: &[String],
    map: &DependencyMap,
    options: &TranslateOptions,
    mapped: &mut BTreeMap<String, String>,
    warnings: &mut BTreeSet<String>,
) -> Result<Vec<DependencyGroup>> {
    let mut groups = Vec::with_capacity(raw_values.len());
    let mut descriptions_dropped = false;
    let mut unmapped_dummy = BTreeSet::new();

    for raw in raw_values {
        let (dependency_text, description) = split_optdepend(raw);
        if description.is_some() {
            descriptions_dropped = true;
        }

        let mut dependency = parse_arch_dependency(dependency_text)
            .with_context(|| format!("failed to parse Arch `optdepend` entry {raw:?}"))?;
        map_dependency(
            &mut dependency,
            "optdepend",
            map,
            false,
            options,
            mapped,
            warnings,
            &mut unmapped_dummy,
        );
        if let Some(constraint) = &dependency.constraint
            && constraint.version.raw.contains('~')
        {
            warnings.insert(format!(
                "version constraint {:?} in optdepend contains '~'; Debian sorts pre-release \
                 versions differently from pacman (kept as-is)",
                constraint.version.raw
            ));
        }
        groups.push(DependencyGroup {
            alternatives: vec![dependency],
            raw: dependency_text.to_string(),
        });
    }

    if descriptions_dropped {
        warnings.insert(
            "Arch optdepend description text was dropped (Debian Suggests has no description field)"
                .to_string(),
        );
    }

    Ok(groups)
}

/// Splits an Arch `optdepend` into its dependency expression and optional
/// description. The description separator is `": "` so epoch colons in
/// versions are not mistaken for it.
fn split_optdepend(raw: &str) -> (&str, Option<&str>) {
    match raw.split_once(": ") {
        Some((dependency, description)) => (dependency.trim(), Some(description.trim())),
        None => (raw.trim(), None),
    }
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
                    "unmapped Arch package name {:?} in {field_name} kept unchanged",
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
            "test-arch": {
                "glibc": "c-library",
                "gtk3": "gtk3"
            }
        },
        "targets": {
            "debian-bookworm": {
                "c-library": "libc6",
                "gtk3": "libgtk-3-0"
            }
        }
    }"#;

    fn test_map() -> DependencyMap {
        DependencyMap::from_json(TEST_MAP_JSON, "test-arch", "debian-bookworm").unwrap()
    }

    fn sample_pkginfo() -> ArchPkginfo {
        ArchPkginfo {
            pkgname: "hello".to_string(),
            pkgver: "1:2.3.4-5".to_string(),
            arch: "x86_64".to_string(),
            pkgdesc: Some("Greeting program".to_string()),
            url: Some("https://example.com".to_string()),
            packager: Some("Ada <ada@example.com>".to_string()),
            depends: vec!["glibc>=2.34".to_string()],
            ..ArchPkginfo::default()
        }
    }

    fn sample_manifest() -> Vec<ManifestEntry> {
        vec![ManifestEntry {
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
        }]
    }

    // ---- Version parsing ----

    #[test]
    fn parses_arch_versions() {
        let v = parse_arch_version("1:2.3.4-5").unwrap();
        assert_eq!(v.epoch, Some(1));
        assert_eq!(v.upstream, "2.3.4");
        assert_eq!(v.revision.as_deref(), Some("5"));
        assert_eq!(v.raw, "1:2.3.4-5");

        let v = parse_arch_version("2.3.4").unwrap();
        assert_eq!(v.epoch, None);
        assert_eq!(v.upstream, "2.3.4");
        assert_eq!(v.revision, None);

        let v = parse_arch_version("2.3.4-1.2").unwrap();
        assert_eq!(v.upstream, "2.3.4");
        assert_eq!(v.revision.as_deref(), Some("1.2"));
    }

    #[test]
    fn rejects_invalid_arch_versions() {
        assert!(parse_arch_version("").is_err());
        assert!(parse_arch_version("x:1.0-1").is_err());
        assert!(parse_arch_version("1.0-").is_err());
        assert!(parse_arch_version(":1.0-1").is_err());
        assert!(parse_arch_version("1.0:2-1").is_err());
        assert!(parse_arch_version("1.0 2-1").is_err());
        assert!(parse_arch_version("1.0-beta-1").is_err());
    }

    // ---- Architecture mapping ----

    #[test]
    fn validates_arch_architectures() {
        assert_eq!(map_arch_architecture("x86_64").unwrap(), "x86_64");
        assert_eq!(map_arch_architecture("aarch64").unwrap(), "aarch64");
        assert_eq!(map_arch_architecture("i686").unwrap(), "i686");
        assert_eq!(map_arch_architecture("armv7h").unwrap(), "armv7h");
        assert_eq!(map_arch_architecture("riscv64").unwrap(), "riscv64");
        assert_eq!(map_arch_architecture("any").unwrap(), "any");

        let err = map_arch_architecture("sparc64").unwrap_err().to_string();
        assert!(err.contains("unsupported Arch architecture"), "{err}");
    }

    // ---- Dependency parsing ----

    #[test]
    fn parses_arch_dependencies_and_constraints() {
        let dep = parse_arch_dependency("glibc").unwrap();
        assert_eq!(dep.source_name, "glibc");
        assert!(dep.constraint.is_none());

        let dep = parse_arch_dependency("glibc>=2.34").unwrap();
        assert_eq!(dep.source_name, "glibc");
        let c = dep.constraint.unwrap();
        assert_eq!(c.op, VersionOp::Ge);
        assert_eq!(c.version.raw, "2.34");

        let dep = parse_arch_dependency("foo=1:2.0-1").unwrap();
        let c = dep.constraint.unwrap();
        assert_eq!(c.op, VersionOp::Eq);
        assert_eq!(c.version.epoch, Some(1));
        assert_eq!(c.version.upstream, "2.0");
        assert_eq!(c.version.revision.as_deref(), Some("1"));

        assert_eq!(
            parse_arch_dependency("a<2").unwrap().constraint.unwrap().op,
            VersionOp::Lt
        );
        assert_eq!(
            parse_arch_dependency("a<=2")
                .unwrap()
                .constraint
                .unwrap()
                .op,
            VersionOp::Le
        );
        assert_eq!(
            parse_arch_dependency("a>2").unwrap().constraint.unwrap().op,
            VersionOp::Gt
        );
    }

    #[test]
    fn rejects_malformed_arch_dependencies() {
        assert!(parse_arch_dependency("").is_err());
        assert!(parse_arch_dependency("foo bar").is_err());
        assert!(parse_arch_dependency("foo | bar").is_err());
        assert!(parse_arch_dependency("foo,bar").is_err());
        assert!(parse_arch_dependency(">=1.0").is_err());
        assert!(parse_arch_dependency("foo>=").is_err());
        assert!(parse_arch_dependency("foo==1.0").is_err());
        assert!(parse_arch_dependency("foo<<1.0").is_err());
        assert!(parse_arch_dependency("foo>>1.0").is_err());
        assert!(parse_arch_dependency("foo>=1.0>=2").is_err());
    }

    // ---- Dependency map / full translation ----

    #[test]
    fn builtin_reverse_map_resolves_common_arch_packages() {
        let map = DependencyMap::builtin(DEFAULT_PROFILE, DEFAULT_TARGET).unwrap();
        assert_eq!(map.resolve("glibc"), Some("libc6"));
        assert_eq!(map.resolve("gcc-libs"), Some("libstdc++6"));
        assert_eq!(map.resolve("zlib"), Some("zlib1g"));
        assert_eq!(map.resolve("wayland"), Some("libwayland-client0"));
        assert_eq!(map.resolve("xz"), Some("liblzma5"));
        assert_eq!(map.resolve("no-such-package"), None);
    }

    #[test]
    fn translates_pkginfo_into_ir() {
        let map = test_map();
        let ir = translate_arch(
            &sample_pkginfo(),
            None,
            sample_manifest(),
            &map,
            &TranslateOptions::default(),
        )
        .unwrap();

        assert_eq!(ir.source_format, "arch");
        assert_eq!(ir.name, "hello");
        assert_eq!(ir.version.epoch, Some(1));
        assert_eq!(ir.version.upstream, "2.3.4");
        assert_eq!(ir.version.revision.as_deref(), Some("5"));
        assert_eq!(ir.architecture, "x86_64");
        assert_eq!(ir.description.as_deref(), Some("Greeting program"));
        assert_eq!(ir.maintainer.as_deref(), Some("Ada <ada@example.com>"));
        assert_eq!(ir.homepage.as_deref(), Some("https://example.com"));
        assert_eq!(ir.relations.depends.len(), 1);
        let dep = &ir.relations.depends[0].alternatives[0];
        assert_eq!(dep.source_name, "glibc");
        assert_eq!(dep.name, "libc6");
        let c = dep.constraint.as_ref().unwrap();
        assert_eq!(c.op, VersionOp::Ge);
        assert_eq!(c.version.upstream, "2.34");
        assert!(ir.scripts.is_empty());
        assert_eq!(ir.files.len(), 1);
        assert_eq!(
            ir.report.mapped_dependencies,
            vec![MappedDependency {
                from: "glibc".to_string(),
                to: "libc6".to_string()
            }]
        );
        assert!(ir.report.warnings.is_empty());
        assert!(ir.report.dropped.is_empty());
    }

    #[test]
    fn fails_on_unmapped_hard_dependency_by_default_and_allows_with_option() {
        let map = test_map();
        let mut info = sample_pkginfo();
        info.depends = vec!["glibc>=2.34".to_string(), "libunknown>=1.0".to_string()];

        let err = translate_arch(
            &info,
            None,
            sample_manifest(),
            &map,
            &TranslateOptions::default(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("unmapped Arch package name"), "{err}");
        assert!(err.contains("libunknown"), "{err}");

        let ir = translate_arch(
            &info,
            None,
            sample_manifest(),
            &map,
            &TranslateOptions {
                allow_unmapped: true,
            },
        )
        .unwrap();
        let dep = &ir.relations.depends[1].alternatives[0];
        assert_eq!(dep.source_name, "libunknown");
        assert_eq!(dep.name, "libunknown");
        assert!(
            ir.report
                .warnings
                .iter()
                .any(|w| w.contains("libunknown") && w.contains("kept unchanged"))
        );
    }

    #[test]
    fn maps_other_relations_leniently_and_reports_dropped_metadata() {
        let map = test_map();
        let mut info = sample_pkginfo();
        info.depends.clear();
        info.conflicts = vec!["old-hello".to_string()];
        info.provides = vec!["hello-virtual=2.3.4".to_string()];
        info.replaces = vec!["old-hello".to_string()];
        info.optdepends = vec!["gtk3: for the GUI".to_string(), "libunknown".to_string()];
        info.makedepends = vec!["rust".to_string()];
        info.checkdepends = vec!["cargo".to_string()];
        info.backup = vec!["etc/hello.conf".to_string()];
        info.licenses = vec!["MIT".to_string()];

        let ir = translate_arch(
            &info,
            None,
            {
                let mut manifest = sample_manifest();
                let mut config = manifest[0].clone();
                config.path = "etc/hello.conf".to_string();
                manifest.push(config);
                manifest
            },
            &map,
            &TranslateOptions::default(),
        )
        .unwrap();

        assert_eq!(ir.relations.conflicts[0].alternatives[0].name, "old-hello");
        assert_eq!(
            ir.relations.provides[0].alternatives[0].name,
            "hello-virtual"
        );
        assert_eq!(ir.relations.replaces[0].alternatives[0].name, "old-hello");
        assert_eq!(ir.relations.suggests.len(), 2);
        assert_eq!(ir.relations.suggests[0].alternatives[0].name, "libgtk-3-0");
        assert_eq!(ir.relations.suggests[1].alternatives[0].name, "libunknown");
        assert_eq!(ir.relations.suggests[0].raw, "gtk3");

        assert!(
            ir.report
                .warnings
                .iter()
                .any(|w| w.contains("optdepend description"))
        );
        assert!(
            ir.report
                .warnings
                .iter()
                .any(|w| w.contains("libunknown") && w.contains("optdepend"))
        );
        assert_eq!(ir.config_files, vec!["etc/hello.conf"]);
        assert!(
            ir.report
                .dropped
                .iter()
                .any(|d| d.starts_with("makedepend:"))
        );
        assert!(
            ir.report
                .dropped
                .iter()
                .any(|d| d.starts_with("checkdepend:"))
        );
        assert_eq!(ir.license.as_deref(), Some("MIT"));
    }

    #[test]
    fn rejects_unsupported_architecture_during_translation() {
        let map = test_map();
        let mut info = sample_pkginfo();
        info.arch = "sparc64".to_string();
        let err = translate_arch(
            &info,
            None,
            sample_manifest(),
            &map,
            &TranslateOptions::default(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("cannot translate architecture"), "{err}");
    }

    #[test]
    fn warns_about_tilde_versions() {
        let map = test_map();
        let mut info = sample_pkginfo();
        info.pkgver = "1.0~rc1-1".to_string();
        info.depends = vec!["glibc>=2.34~rc1".to_string()];

        let ir = translate_arch(
            &info,
            None,
            sample_manifest(),
            &map,
            &TranslateOptions::default(),
        )
        .unwrap();
        assert!(
            ir.report
                .warnings
                .iter()
                .any(|w| w.contains("version \"1.0~rc1-1\" contains '~'"))
        );
        assert!(
            ir.report
                .warnings
                .iter()
                .any(|w| w.contains("2.34~rc1") && w.contains("constraint"))
        );
    }

    #[test]
    fn translates_arch_install_script_hooks_and_warns() {
        let map = test_map();
        let install = "\
pre_install() { echo pre_in:$1; }
post_install() { echo post_in:$1; }
function pre_upgrade { echo pre_up:$1:$2; }
post_upgrade() { pacman -Q hello; echo post_up:$1:$2; }
pre_remove() { echo pre_rm:$1; }
post_remove() { echo post_rm:$1; }
";
        let ir = translate_arch(
            &sample_pkginfo(),
            Some(install),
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
                LifecycleEvent::PostInstall,
                LifecycleEvent::PreUpgrade,
                LifecycleEvent::PostUpgrade,
                LifecycleEvent::PreRemove,
                LifecycleEvent::PostRemove,
            ]
        );
        assert!(ir.scripts[1].body.contains("post_install \"$@\""));
        assert!(ir.scripts[2].body.contains("pre_upgrade \"$@\""));
        assert!(
            ir.report
                .warnings
                .iter()
                .any(|w| w.contains("pacman") && w.contains("Arch-specific"))
        );
        assert!(ir.report.warnings.iter().any(|w| w.contains("purge")));
    }
}

//! Translation from Debian metadata (`DebControl`) into the normalized IR.
//!
//! Covers:
//! - architecture name translation (`amd64` -> `x86_64`, ...)
//! - Debian version parsing and Arch pkgver/pkgrel conversion
//! - relationship parsing (commas, `|` alternatives, version constraints,
//!   multiarch qualifiers)
//! - dependency name mapping through a release-keyed map
//!   (Debian name -> canonical capability -> Arch name)
//! - reporting of unmapped names, dropped weak dependencies, and `~` versions
#![allow(dead_code)] // Wired into the conversion pipeline in upcoming steps.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, bail};
use serde::Deserialize;

use crate::formats::deb::control::{DebControl, DebScripts};
use crate::ir::{
    ConversionReport, Dependency, DependencyGroup, LifecycleEvent, LifecycleScript,
    MappedDependency, PackageIR, PackageRelations, Version, VersionConstraint, VersionOp,
};
use crate::rootfs::ManifestEntry;

/// Default source distro profile used by the built-in dependency map.
pub const DEFAULT_PROFILE: &str = "debian-bookworm";
/// Default target distro used by the built-in dependency map.
pub const DEFAULT_TARGET: &str = "archlinux";

/// Options controlling dependency translation.
#[derive(Debug, Clone, Default)]
pub struct TranslateOptions {
    /// When true, unmapped hard dependencies are kept unchanged and only
    /// reported as warnings. Default: false (fail on unmapped hard deps).
    pub allow_unmapped: bool,
}

/// Dependency map after selecting one source profile and one target.
///
/// Data flow: source package name -> canonical capability -> target package.
#[derive(Debug, Clone)]
pub struct DependencyMap {
    source_profile: String,
    target_profile: String,
    source_to_canonical: BTreeMap<String, String>,
    canonical_to_target: BTreeMap<String, String>,
}

/// Raw JSON layout of `dependency-map.json`.
#[derive(Debug, Deserialize)]
struct DependencyMapFile {
    /// Release-keyed profiles: profile name -> (source package -> canonical capability).
    profiles: BTreeMap<String, BTreeMap<String, String>>,
    /// Target distros: target name -> (canonical capability -> target package).
    targets: BTreeMap<String, BTreeMap<String, String>>,
}

impl DependencyMap {
    /// Loads the dependency map bundled with the binary.
    pub fn builtin(source_profile: &str, target_profile: &str) -> Result<Self> {
        Self::from_json(
            include_str!("../../../dependency-map.json"),
            source_profile,
            target_profile,
        )
    }

    /// Parses a dependency map JSON string and selects the given profiles.
    pub fn from_json(json: &str, source_profile: &str, target_profile: &str) -> Result<Self> {
        let file: DependencyMapFile =
            serde_json::from_str(json).context("failed to parse dependency map JSON")?;

        let source_to_canonical =
            file.profiles
                .get(source_profile)
                .cloned()
                .with_context(|| {
                    let available: Vec<&str> = file.profiles.keys().map(String::as_str).collect();
                    format!(
                        "dependency map has no source profile {source_profile:?} (available: {})",
                        available.join(", ")
                    )
                })?;

        let canonical_to_target = file.targets.get(target_profile).cloned().with_context(|| {
            let available: Vec<&str> = file.targets.keys().map(String::as_str).collect();
            format!(
                "dependency map has no target {target_profile:?} (available: {})",
                available.join(", ")
            )
        })?;

        // Catch incomplete maps early rather than failing mid-conversion.
        for (source_name, canonical) in &source_to_canonical {
            if !canonical_to_target.contains_key(canonical) {
                bail!(
                    "dependency map profile {source_profile:?} maps {source_name:?} to canonical \
                     capability {canonical:?}, but target {target_profile:?} has no mapping for it"
                );
            }
        }

        Ok(Self {
            source_profile: source_profile.to_string(),
            target_profile: target_profile.to_string(),
            source_to_canonical,
            canonical_to_target,
        })
    }

    /// Resolves a source package name through canonical capability to the
    /// target package name. Returns `None` when the name is unknown.
    pub fn resolve(&self, source_name: &str) -> Option<&str> {
        let capability = self.source_to_canonical.get(source_name)?;
        self.canonical_to_target.get(capability).map(String::as_str)
    }

    /// Source profile name selected for this map.
    pub fn source_profile(&self) -> &str {
        &self.source_profile
    }

    /// Target name selected for this map.
    pub fn target_profile(&self) -> &str {
        &self.target_profile
    }
}

/// Translates Debian control metadata + payload manifest into a [`PackageIR`].
pub fn translate_deb(
    control: &DebControl,
    manifest: Vec<ManifestEntry>,
    map: &DependencyMap,
    options: &TranslateOptions,
) -> Result<PackageIR> {
    // Deduplicated report collections (BTree* keeps output deterministic).
    let mut warnings: BTreeSet<String> = BTreeSet::new();
    let mut dropped: Vec<String> = Vec::new();
    let mut mapped: BTreeMap<String, String> = BTreeMap::new();
    let mut unmapped_hard: BTreeSet<String> = BTreeSet::new();

    // ---- Version ----
    let version = parse_deb_version(&control.version).with_context(|| {
        format!(
            "invalid version {:?} for package {:?}",
            control.version, control.package
        )
    })?;
    if control.version.contains('~') {
        warnings.insert(format!(
            "version {:?} contains '~'; pacman sorts pre-release versions differently from Debian (kept as-is)",
            control.version
        ));
    }

    // ---- Architecture ----
    let architecture = map_debian_architecture(&control.architecture).with_context(|| {
        format!(
            "cannot translate architecture {:?} for package {:?}",
            control.architecture, control.package
        )
    })?;

    // ---- Maintainer scripts ----
    // Shell scripts are mapped to Arch lifecycle events. Unsupported script
    // interpreters fail here before any package is written.
    let scripts = translate_scripts(&control.scripts, &mut warnings).with_context(|| {
        format!(
            "failed to translate maintainer scripts of package {:?}",
            control.package
        )
    })?;

    // ---- Relationships ----
    // Hard dependencies are strict: unknown names fail unless allowed.
    let relations = PackageRelations {
        depends: translate_relation_field(
            control.depends.as_deref(),
            "Depends",
            map,
            true,
            options,
            &mut mapped,
            &mut warnings,
            &mut unmapped_hard,
        )?,
        pre_depends: translate_relation_field(
            control.pre_depends.as_deref(),
            "Pre-Depends",
            map,
            true,
            options,
            &mut mapped,
            &mut warnings,
            &mut unmapped_hard,
        )?,
        // Other relationship fields are lenient: unknown names are kept as-is
        // and flagged in the report instead of blocking conversion.
        conflicts: translate_relation_field(
            control.conflicts.as_deref(),
            "Conflicts",
            map,
            false,
            options,
            &mut mapped,
            &mut warnings,
            &mut unmapped_hard,
        )?,
        breaks: translate_relation_field(
            control.breaks.as_deref(),
            "Breaks",
            map,
            false,
            options,
            &mut mapped,
            &mut warnings,
            &mut unmapped_hard,
        )?,
        provides: translate_relation_field(
            control.provides.as_deref(),
            "Provides",
            map,
            false,
            options,
            &mut mapped,
            &mut warnings,
            &mut unmapped_hard,
        )?,
        replaces: translate_relation_field(
            control.replaces.as_deref(),
            "Replaces",
            map,
            false,
            options,
            &mut mapped,
            &mut warnings,
            &mut unmapped_hard,
        )?,
        recommends: translate_relation_field(
            control.recommends.as_deref(),
            "Recommends",
            map,
            false,
            options,
            &mut mapped,
            &mut warnings,
            &mut unmapped_hard,
        )?,
        suggests: translate_relation_field(
            control.suggests.as_deref(),
            "Suggests",
            map,
            false,
            options,
            &mut mapped,
            &mut warnings,
            &mut unmapped_hard,
        )?,
    };

    // Fail after checking all fields so the user sees every unmapped name.
    if !unmapped_hard.is_empty() {
        let names: Vec<String> = unmapped_hard.into_iter().collect();
        bail!(
            "unmapped Debian package name(s) in hard dependencies: {}. \
             Add entries to dependency-map.json for profile {:?} or pass \
             --allow-unmapped to keep the original names unchanged",
            names.join(", "),
            map.source_profile()
        );
    }

    // Weak dependencies stay in the IR, but the Arch writer cannot express
    // them, so list them as dropped for this target.
    if !relations.recommends.is_empty() {
        dropped.push(format!(
            "Recommends: {} (not emitted for Arch target)",
            join_raw_groups(&relations.recommends)
        ));
    }
    if !relations.suggests.is_empty() {
        dropped.push(format!(
            "Suggests: {} (not emitted for Arch target)",
            join_raw_groups(&relations.suggests)
        ));
    }

    let report = ConversionReport {
        warnings: warnings.into_iter().collect(),
        dropped,
        mapped_dependencies: mapped
            .into_iter()
            .map(|(from, to)| MappedDependency { from, to })
            .collect(),
    };

    Ok(PackageIR {
        source_format: "deb".to_string(),
        name: control.package.clone(),
        version,
        architecture,
        description: control.description.clone(),
        maintainer: control.maintainer.clone(),
        homepage: control.homepage.clone(),
        section: control.section.clone(),
        priority: control.priority.clone(),
        relations,
        scripts,
        files: manifest,
        report,
    })
}

/// Parses a Debian version string into `epoch:upstream-revision` parts.
///
/// Rules:
/// - epoch is the digits before the first `:` (if any);
/// - revision is the text after the **last** `-` (if any);
/// - upstream can therefore contain hyphens as long as a revision exists.
pub fn parse_deb_version(raw: &str) -> Result<Version> {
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
                bail!("empty Debian revision in version {raw:?}");
            }
            (upstream, Some(revision.to_string()))
        }
        None => (rest, None),
    };

    if upstream.is_empty() {
        bail!("empty upstream version in {raw:?}");
    }

    Ok(Version {
        epoch,
        upstream: upstream.to_string(),
        revision,
        raw: raw.to_string(),
    })
}

/// Arch-specific view of a parsed [`Version`]: `[epoch:]pkgver-pkgrel`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchVersion {
    /// Pacman epoch, if present.
    pub epoch: Option<u32>,
    /// Pacman package version (without epoch/release).
    pub pkgver: String,
    /// Pacman package release (Debian revision, or `1` when absent).
    pub pkgrel: String,
}

impl ArchVersion {
    /// Renders the full pacman version string, e.g. `1:2.3.4-1`.
    pub fn to_string_full(&self) -> String {
        let mut out = String::new();
        if let Some(epoch) = self.epoch {
            out.push_str(&epoch.to_string());
            out.push(':');
        }
        out.push_str(&self.pkgver);
        out.push('-');
        out.push_str(&self.pkgrel);
        out
    }
}

/// Converts a parsed Debian [`Version`] into Arch `epoch/pkgver/pkgrel` parts.
///
/// Debian revisions map to Arch `pkgrel`; if Debian has no revision, `1` is
/// used. Hyphens are not allowed in an Arch `pkgver`, so an upstream version
/// containing one is rejected with a clear error.
pub fn to_arch_version(version: &Version) -> Result<ArchVersion> {
    if version.upstream.is_empty() {
        bail!("cannot create Arch pkgver from empty upstream version");
    }
    if version.upstream.contains('-') {
        bail!(
            "upstream version {:?} contains '-', which is not allowed in an Arch pkgver \
             (use a local fix or map the version manually)",
            version.upstream
        );
    }
    if version
        .upstream
        .chars()
        .any(|c| c.is_whitespace() || c == '/')
    {
        bail!(
            "upstream version {:?} contains characters not allowed in an Arch pkgver",
            version.upstream
        );
    }

    let pkgrel = version.revision.clone().unwrap_or_else(|| "1".to_string());
    if pkgrel.contains('-') || pkgrel.chars().any(char::is_whitespace) {
        bail!("Debian revision {:?} is not a valid Arch pkgrel", pkgrel);
    }

    Ok(ArchVersion {
        epoch: version.epoch,
        pkgver: version.upstream.clone(),
        pkgrel,
    })
}

/// Translates a Debian architecture name to its Arch equivalent.
pub fn map_debian_architecture(arch: &str) -> Result<String> {
    let mapped = match arch {
        "amd64" => "x86_64",
        "arm64" => "aarch64",
        "i386" => "i686",
        "all" => "any",
        other => bail!(
            "unsupported Debian architecture {other:?} \
             (supported: amd64, arm64, i386, all)"
        ),
    };
    Ok(mapped.to_string())
}

/// Parses a Debian relationship field such as:
/// `libc6 (>= 2.34), libgtk-3-0 | libgtk-4-1 (>= 4.0), foo:any (<< 2.0)`.
///
/// Produces one [`DependencyGroup`] per comma-separated entry, with one
/// [`Dependency`] per `|` alternative. Original group text is kept in `raw`.
pub fn parse_relations(field: &str) -> Result<Vec<DependencyGroup>> {
    let mut groups = Vec::new();

    for raw_group in field.split(',') {
        let raw_group = raw_group.trim();
        if raw_group.is_empty() {
            // Handles trailing commas / empty fields gracefully.
            continue;
        }

        let mut alternatives = Vec::new();
        for raw_alt in raw_group.split('|') {
            let raw_alt = raw_alt.trim();
            if raw_alt.is_empty() {
                bail!("empty alternative in relationship {raw_group:?}");
            }
            alternatives.push(parse_dependency(raw_alt)?);
        }

        groups.push(DependencyGroup {
            alternatives,
            raw: raw_group.to_string(),
        });
    }

    Ok(groups)
}

/// Parses one dependency alternative like `libc6 (>= 2.34)` or `foo:any`.
fn parse_dependency(raw: &str) -> Result<Dependency> {
    // Split off the optional `(op version)` constraint.
    let (name_part, constraint) = if let Some(open) = raw.find('(') {
        // There must be a closing parenthesis, and nothing else after it.
        let after_open = &raw[open + 1..];
        let Some(close_rel) = after_open.find(')') else {
            bail!("unbalanced '(' in dependency {raw:?}");
        };
        let close = open + 1 + close_rel;
        let trailing = raw[close + 1..].trim();
        if !trailing.is_empty() {
            bail!("unexpected text after ')' in dependency {raw:?}");
        }
        let inside = after_open[..close_rel].trim();
        if inside.is_empty() {
            bail!("empty version constraint in dependency {raw:?}");
        }
        (
            raw[..open].trim(),
            Some(parse_version_constraint(inside, raw)?),
        )
    } else {
        if raw.contains(')') {
            bail!("unbalanced ')' in dependency {raw:?}");
        }
        (raw.trim(), None)
    };

    if name_part.is_empty() {
        bail!("dependency has an empty package name: {raw:?}");
    }
    if name_part.chars().any(char::is_whitespace) {
        bail!("unsupported trailing text or architecture restriction in dependency {raw:?}");
    }

    // Strip a multiarch qualifier such as `:any` or `:native`.
    let name = name_part
        .split_once(':')
        .map(|(before, _qualifier)| before)
        .unwrap_or(name_part)
        .trim();
    if name.is_empty() {
        bail!("dependency has an empty package name before ':' in {raw:?}");
    }

    Ok(Dependency {
        // Initially the source name; translation replaces it when mapped.
        name: name.to_string(),
        source_name: name.to_string(),
        constraint,
    })
}

/// Parses `op version` inside dependency parentheses.
fn parse_version_constraint(inside: &str, full_dependency: &str) -> Result<VersionConstraint> {
    // Longest operators first so `<<` is not mistaken for `<`.
    let (op, version_text) = if let Some(rest) = inside.strip_prefix("<<") {
        (VersionOp::Lt, rest)
    } else if let Some(rest) = inside.strip_prefix("<=") {
        (VersionOp::Le, rest)
    } else if let Some(rest) = inside.strip_prefix(">=") {
        (VersionOp::Ge, rest)
    } else if let Some(rest) = inside.strip_prefix(">>") {
        (VersionOp::Gt, rest)
    } else if let Some(rest) = inside.strip_prefix('=') {
        (VersionOp::Eq, rest)
    } else if let Some(rest) = inside.strip_prefix('<') {
        // Debian's single `<` is a deprecated alias for `<=`.
        (VersionOp::Le, rest)
    } else if let Some(rest) = inside.strip_prefix('>') {
        // Debian's single `>` is a deprecated alias for `>=`.
        (VersionOp::Ge, rest)
    } else {
        bail!("unsupported version constraint {inside:?} in dependency {full_dependency:?}");
    };

    let version_text = version_text.trim();
    if version_text.is_empty() {
        bail!("missing version after operator in dependency {full_dependency:?}");
    }

    Ok(VersionConstraint {
        op,
        version: parse_deb_version(version_text).with_context(|| {
            format!("invalid constraint version in dependency {full_dependency:?}")
        })?,
    })
}

/// Parses, maps, and translates one relationship field into IR dependency
/// groups. Shared by all relationship fields.
#[allow(clippy::too_many_arguments)]
fn translate_relation_field(
    raw_field: Option<&str>,
    field_name: &str,
    map: &DependencyMap,
    strict: bool,
    options: &TranslateOptions,
    mapped: &mut BTreeMap<String, String>,
    warnings: &mut BTreeSet<String>,
    unmapped_hard: &mut BTreeSet<String>,
) -> Result<Vec<DependencyGroup>> {
    let Some(raw_field) = raw_field else {
        return Ok(Vec::new());
    };

    let mut groups = parse_relations(raw_field)
        .with_context(|| format!("failed to parse `{field_name}` field"))?;

    for group in &mut groups {
        for dependency in &mut group.alternatives {
            match map.resolve(&dependency.source_name) {
                Some(target_name) => {
                    dependency.name = target_name.to_string();
                    mapped
                        .entry(dependency.source_name.clone())
                        .or_insert_with(|| target_name.to_string());
                }
                None => {
                    // Keep the original name, but flag it.
                    if strict && !options.allow_unmapped {
                        unmapped_hard
                            .insert(format!("{} (in {field_name})", dependency.source_name));
                    } else {
                        warnings.insert(format!(
                            "unmapped package name {:?} in {field_name} kept unchanged",
                            dependency.source_name
                        ));
                    }
                    dependency.name = dependency.source_name.clone();
                }
            }

            if let Some(constraint) = &dependency.constraint
                && constraint.version.raw.contains('~')
            {
                warnings.insert(format!(
                    "version constraint {:?} in {field_name} contains '~'; \
                     pacman sorts pre-release versions differently from Debian (kept as-is)",
                    constraint.version.raw
                ));
            }
        }
    }

    Ok(groups)
}

/// Reconstructs a comma-separated list from raw group strings for reports.
fn join_raw_groups(groups: &[DependencyGroup]) -> String {
    groups
        .iter()
        .map(|group| group.raw.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Shell interpreter used by a Debian maintainer script.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScriptInterpreter {
    /// POSIX shell (`/bin/sh`, also used for Debian's `/bin/dash` scripts).
    Sh,
    /// Bash (`/bin/bash`).
    Bash,
}

/// Shell invocation details parsed from a script's shebang.
struct ScriptShell {
    /// Interpreter to run the script with.
    interpreter: ScriptInterpreter,
    /// Shell option flags from the shebang (for example `-e` in `#!/bin/sh -e`).
    flags: Vec<String>,
}

impl ScriptInterpreter {
    /// Reads the script shebang and maps it to an interpreter available on
    /// Arch. Scripts without a shebang default to `/bin/sh`.
    fn detect(script_name: &str, body: &str) -> Result<ScriptShell> {
        let mut flags = Vec::new();

        let default = || ScriptShell {
            interpreter: Self::Sh,
            flags: Vec::new(),
        };
        let Some(first_line) = body.lines().next() else {
            return Ok(default());
        };
        let Some(shebang) = first_line.strip_prefix("#!") else {
            return Ok(default());
        };

        let mut words = shebang.split_whitespace();
        let program = words.next().unwrap_or("");
        let mut base = program.rsplit('/').next().unwrap_or(program);
        // `#!/usr/bin/env bash` -> look at the command passed to `env`.
        if base == "env" {
            // Skip options passed to `env` itself (e.g. `env -S bash -e`).
            let mut next = words.next().unwrap_or("");
            while next.starts_with('-') {
                next = words.next().unwrap_or("");
            }
            base = next.rsplit('/').next().unwrap_or(next);
        }

        let interpreter = match base {
            "sh" | "dash" => Self::Sh,
            "bash" => Self::Bash,
            other => bail!(
                "unsupported interpreter {other:?} in Debian `{script_name}` script \
                 (only sh and bash scripts can be translated)"
            ),
        };

        // Linux passes the rest of the shebang as an optional argument. Keep
        // only option groups made of flags understood by both sh and bash.
        for word in words {
            if word.starts_with('-')
                && word.len() > 1
                && word[1..]
                    .chars()
                    .all(|c| matches!(c, 'e' | 'u' | 'x' | 'v'))
            {
                flags.push(word.to_string());
            }
        }

        Ok(ScriptShell { interpreter, flags })
    }

    /// Absolute interpreter path available in the pacman chroot.
    fn program(self) -> &'static str {
        match self {
            Self::Sh => "/bin/sh",
            Self::Bash => "/bin/bash",
        }
    }
}

/// Picks a heredoc delimiter that does not appear as a line in the script.
fn heredoc_delimiter(body: &str) -> String {
    let base = "PKGCONV_DEB_SCRIPT_EOF";
    let collides = |candidate: &str| body.lines().any(|line| line == candidate);
    if !collides(base) {
        return base.to_string();
    }
    let mut counter = 1;
    loop {
        let candidate = format!("{base}_{counter}");
        if !collides(&candidate) {
            return candidate;
        }
        counter += 1;
    }
}

/// Builds an Arch `.INSTALL` function body that runs the original Debian
/// script through its shell interpreter with Debian's action argument(s).
///
/// The script body is embedded in a quoted heredoc, so its own `$1`, `$2`,
/// `exit` calls, and `set -e` stay isolated in a child shell process.
fn render_script_invocation(
    script_name: &str,
    body: &str,
    action: &str,
    extra_args: &[&str],
) -> Result<String> {
    let shell = ScriptInterpreter::detect(script_name, body)?;
    let delimiter = heredoc_delimiter(body);

    let mut command = shell.interpreter.program().to_string();
    // Preserve shebang flags such as `-e`; the shebang line itself is only a
    // comment once the body is piped to the child shell via stdin.
    for flag in &shell.flags {
        command.push(' ');
        command.push_str(flag);
    }
    command.push_str(" -s -- ");
    command.push_str(action);
    for arg in extra_args {
        command.push(' ');
        command.push_str(arg);
    }

    let mut code = format!("{command} <<'{delimiter}' || return $?\n");
    code.push_str(body);
    if !body.ends_with('\n') {
        code.push('\n');
    }
    code.push_str(&delimiter);
    code.push('\n');
    Ok(code)
}

/// Appends one script invocation to a lifecycle event's body.
fn add_script_invocation(
    per_event: &mut BTreeMap<LifecycleEvent, Vec<String>>,
    event: LifecycleEvent,
    script_name: &str,
    body: &str,
    action: &str,
    extra_args: &[&str],
) -> Result<()> {
    let code = render_script_invocation(script_name, body, action, extra_args)?;
    per_event.entry(event).or_default().push(code);
    Ok(())
}

/// Translates Debian maintainer scripts into Arch lifecycle scripts.
///
/// Debian invokes one script per phase and selects the action with `$1`;
/// Arch invokes separate functions per lifecycle event. Each generated body
/// runs the original script body with the matching Debian action:
///
/// - `preinst` -> `pre_install install`, `pre_upgrade upgrade "$old"`
/// - `postinst` -> `post_install configure`, `post_upgrade configure "$old"`
/// - `prerm` -> `pre_upgrade upgrade "$new"`, `pre_remove remove`
/// - `postrm` -> `post_upgrade upgrade "$new"`, `post_remove remove`
///
/// On upgrade, Arch passes `$1 = new version` and `$2 = old version`.
fn translate_scripts(
    scripts: &DebScripts,
    warnings: &mut BTreeSet<String>,
) -> Result<Vec<LifecycleScript>> {
    if scripts.is_empty() {
        return Ok(Vec::new());
    }

    let mut per_event: BTreeMap<LifecycleEvent, Vec<String>> = BTreeMap::new();

    // Fresh install.
    if let Some(body) = &scripts.preinst {
        add_script_invocation(
            &mut per_event,
            LifecycleEvent::PreInstall,
            "preinst",
            body,
            "install",
            &[],
        )?;
    }
    if let Some(body) = &scripts.postinst {
        add_script_invocation(
            &mut per_event,
            LifecycleEvent::PostInstall,
            "postinst",
            body,
            "configure",
            &[],
        )?;
    }

    // Upgrade. Order mirrors dpkg: old prerm, new preinst, old postrm, new postinst.
    if let Some(body) = &scripts.prerm {
        add_script_invocation(
            &mut per_event,
            LifecycleEvent::PreUpgrade,
            "prerm",
            body,
            "upgrade",
            &["\"$1\""],
        )?;
    }
    if let Some(body) = &scripts.preinst {
        add_script_invocation(
            &mut per_event,
            LifecycleEvent::PreUpgrade,
            "preinst",
            body,
            "upgrade",
            &["\"$2\""],
        )?;
    }
    if let Some(body) = &scripts.postrm {
        add_script_invocation(
            &mut per_event,
            LifecycleEvent::PostUpgrade,
            "postrm",
            body,
            "upgrade",
            &["\"$1\""],
        )?;
    }
    if let Some(body) = &scripts.postinst {
        add_script_invocation(
            &mut per_event,
            LifecycleEvent::PostUpgrade,
            "postinst",
            body,
            "configure",
            &["\"$2\""],
        )?;
    }

    // Removal.
    if let Some(body) = &scripts.prerm {
        add_script_invocation(
            &mut per_event,
            LifecycleEvent::PreRemove,
            "prerm",
            body,
            "remove",
            &[],
        )?;
    }
    if let Some(body) = &scripts.postrm {
        add_script_invocation(
            &mut per_event,
            LifecycleEvent::PostRemove,
            "postrm",
            body,
            "remove",
            &[],
        )?;
    }

    // Make the semantic gap visible in the conversion report.
    warnings.insert(
        "maintainer scripts were translated to Arch lifecycle hooks; original Debian script \
         bodies run via sh/bash and may reference Debian-only tools"
            .to_string(),
    );
    if let Some(body) = &scripts.postrm
        && body.contains("purge")
    {
        warnings.insert(
            "Debian `postrm purge` has no Arch equivalent (pacman has no purge step) and is \
             not run"
                .to_string(),
        );
    }

    // Warn about common Debian-only helpers referenced by the scripts.
    const DEBIAN_ONLY_TOOLS: &[&str] = &[
        "dpkg",
        "debconf",
        "ucf",
        "update-rc.d",
        "invoke-rc.d",
        "deb-systemd-helper",
        "deb-systemd-invoke",
        "dpkg-maintscript-helper",
        "update-alternatives",
    ];
    let named_scripts = [
        ("preinst", &scripts.preinst),
        ("postinst", &scripts.postinst),
        ("prerm", &scripts.prerm),
        ("postrm", &scripts.postrm),
    ];
    for (script_name, body) in named_scripts {
        let Some(body) = body else { continue };
        let found: Vec<&str> = DEBIAN_ONLY_TOOLS
            .iter()
            .copied()
            .filter(|tool| body.contains(tool))
            .collect();
        if !found.is_empty() {
            warnings.insert(format!(
                "maintainer script `{script_name}` references Debian-only command(s): {}; \
                 they likely do not exist on Arch",
                found.join(", ")
            ));
        }
    }

    let scripts = per_event
        .into_iter()
        .map(|(event, bodies)| LifecycleScript {
            event,
            body: bodies.concat(),
        })
        .collect();
    Ok(scripts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rootfs::EntryKind;

    const TEST_MAP_JSON: &str = r#"{
        "profiles": {
            "test-deb": {
                "libc6": "c-library",
                "libgtk-3-0": "gtk3"
            }
        },
        "targets": {
            "archlinux": {
                "c-library": "glibc",
                "gtk3": "gtk3"
            }
        }
    }"#;

    fn test_map() -> DependencyMap {
        DependencyMap::from_json(TEST_MAP_JSON, "test-deb", "archlinux").unwrap()
    }

    fn sample_control() -> DebControl {
        DebControl {
            package: "hello".to_string(),
            version: "1:2.3.4-5".to_string(),
            architecture: "amd64".to_string(),
            maintainer: Some("Ada <ada@example.com>".to_string()),
            description: Some("Greeting program".to_string()),
            homepage: Some("https://example.com".to_string()),
            section: Some("utils".to_string()),
            priority: Some("optional".to_string()),
            depends: Some("libc6 (>= 2.34)".to_string()),
            pre_depends: None,
            recommends: None,
            suggests: None,
            conflicts: None,
            breaks: None,
            provides: None,
            replaces: None,
            scripts: DebScripts::default(),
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
            mtime: 0,
        }]
    }

    // ---- Version parsing ----

    #[test]
    fn parses_debian_versions() {
        let v = parse_deb_version("1:2.3.4-1").unwrap();
        assert_eq!(v.epoch, Some(1));
        assert_eq!(v.upstream, "2.3.4");
        assert_eq!(v.revision.as_deref(), Some("1"));
        assert_eq!(v.raw, "1:2.3.4-1");

        let v = parse_deb_version("2.3.4-5ubuntu1").unwrap();
        assert_eq!(v.epoch, None);
        assert_eq!(v.upstream, "2.3.4");
        assert_eq!(v.revision.as_deref(), Some("5ubuntu1"));

        let v = parse_deb_version("1.0").unwrap();
        assert_eq!(v.epoch, None);
        assert_eq!(v.upstream, "1.0");
        assert_eq!(v.revision, None);

        // Upstream may contain hyphens; revision is after the last one.
        let v = parse_deb_version("1.0-beta-2").unwrap();
        assert_eq!(v.upstream, "1.0-beta");
        assert_eq!(v.revision.as_deref(), Some("2"));
    }

    #[test]
    fn rejects_invalid_debian_versions() {
        assert!(parse_deb_version("").is_err());
        assert!(parse_deb_version("x:1.0").is_err());
        assert!(parse_deb_version("1.0-").is_err());
        assert!(parse_deb_version(":1.0").is_err());
        assert!(parse_deb_version("1.0:2").is_err());
        assert!(parse_deb_version("1.0 2").is_err());
    }

    #[test]
    fn converts_versions_to_arch_parts() {
        let version = parse_deb_version("1:2.3.4-5").unwrap();
        let arch = to_arch_version(&version).unwrap();
        assert_eq!(arch.epoch, Some(1));
        assert_eq!(arch.pkgver, "2.3.4");
        assert_eq!(arch.pkgrel, "5");
        assert_eq!(arch.to_string_full(), "1:2.3.4-5");

        // Missing Debian revision defaults pkgrel to 1.
        let arch = to_arch_version(&parse_deb_version("2.3.4").unwrap()).unwrap();
        assert_eq!(arch.epoch, None);
        assert_eq!(arch.pkgver, "2.3.4");
        assert_eq!(arch.pkgrel, "1");
        assert_eq!(arch.to_string_full(), "2.3.4-1");

        // Hyphen in upstream is not representable as an Arch pkgver.
        let version = parse_deb_version("1.0-beta-2").unwrap();
        assert!(to_arch_version(&version).is_err());
    }

    // ---- Architecture mapping ----

    #[test]
    fn maps_debian_architectures() {
        assert_eq!(map_debian_architecture("amd64").unwrap(), "x86_64");
        assert_eq!(map_debian_architecture("arm64").unwrap(), "aarch64");
        assert_eq!(map_debian_architecture("i386").unwrap(), "i686");
        assert_eq!(map_debian_architecture("all").unwrap(), "any");

        let err = map_debian_architecture("sparc").unwrap_err().to_string();
        assert!(err.contains("unsupported Debian architecture"), "{err}");
    }

    // ---- Relationship parsing ----

    #[test]
    fn parses_alternatives_constraints_and_qualifiers() {
        let groups = parse_relations(
            "libc6 (>= 2.34), libgtk-3-0 | libgtk-4-1 (>= 4.0), foo:any (<< 2.0), bar (= 1:2.0-1)",
        )
        .unwrap();

        assert_eq!(groups.len(), 4);

        assert_eq!(groups[0].raw, "libc6 (>= 2.34)");
        assert_eq!(groups[0].alternatives.len(), 1);
        assert_eq!(groups[0].alternatives[0].source_name, "libc6");
        assert_eq!(groups[0].alternatives[0].name, "libc6");
        let constraint = groups[0].alternatives[0].constraint.as_ref().unwrap();
        assert_eq!(constraint.op, VersionOp::Ge);
        assert_eq!(constraint.version.raw, "2.34");

        assert_eq!(groups[1].raw, "libgtk-3-0 | libgtk-4-1 (>= 4.0)");
        assert_eq!(groups[1].alternatives.len(), 2);
        assert_eq!(groups[1].alternatives[1].source_name, "libgtk-4-1");
        assert_eq!(
            groups[1].alternatives[1].constraint.as_ref().unwrap().op,
            VersionOp::Ge
        );

        // `:any` qualifier is stripped; `<<` maps to strict less-than.
        let foo = &groups[2].alternatives[0];
        assert_eq!(foo.source_name, "foo");
        let constraint = foo.constraint.as_ref().unwrap();
        assert_eq!(constraint.op, VersionOp::Lt);
        assert_eq!(constraint.version.epoch, None);
        assert_eq!(constraint.version.upstream, "2.0");

        let bar = &groups[3].alternatives[0];
        let constraint = bar.constraint.as_ref().unwrap();
        assert_eq!(constraint.op, VersionOp::Eq);
        assert_eq!(constraint.version.epoch, Some(1));
        assert_eq!(constraint.version.upstream, "2.0");
        assert_eq!(constraint.version.revision.as_deref(), Some("1"));
    }

    #[test]
    fn normalizes_deprecated_single_char_operators() {
        let groups = parse_relations("a (< 2), b (> 3), c (>> 4)").unwrap();
        assert_eq!(
            groups[0].alternatives[0].constraint.as_ref().unwrap().op,
            VersionOp::Le
        );
        assert_eq!(
            groups[1].alternatives[0].constraint.as_ref().unwrap().op,
            VersionOp::Ge
        );
        assert_eq!(
            groups[2].alternatives[0].constraint.as_ref().unwrap().op,
            VersionOp::Gt
        );
    }

    #[test]
    fn rejects_malformed_relationships() {
        assert!(parse_relations("libc6 (>= 2.34").is_err());
        assert!(parse_relations("libc6 ()").is_err());
        assert!(parse_relations("libc6 (>= 2.34) junk").is_err());
        assert!(parse_relations("libc6 (?? 2.34)").is_err());
        assert!(parse_relations("libc6 (>= )").is_err());
        assert!(parse_relations("a | ").is_err());
        assert!(parse_relations("foo [amd64]").is_err());
    }

    // ---- Dependency map ----

    #[test]
    fn builtin_dependency_map_resolves_common_packages() {
        let map = DependencyMap::builtin(DEFAULT_PROFILE, DEFAULT_TARGET).unwrap();
        assert_eq!(map.resolve("libc6"), Some("glibc"));
        assert_eq!(map.resolve("libstdc++6"), Some("gcc-libs"));
        assert_eq!(map.resolve("libgtk-3-0"), Some("gtk3"));
        assert_eq!(map.resolve("no-such-package"), None);
    }

    #[test]
    fn dependency_map_reports_bad_profiles_and_incomplete_targets() {
        assert!(DependencyMap::from_json(TEST_MAP_JSON, "nope", "archlinux").is_err());
        assert!(DependencyMap::from_json(TEST_MAP_JSON, "test-deb", "nope").is_err());

        let incomplete = r#"{
            "profiles": { "test-deb": { "libc6": "c-library", "foo": "missing-cap" } },
            "targets": { "archlinux": { "c-library": "glibc" } }
        }"#;
        let err = DependencyMap::from_json(incomplete, "test-deb", "archlinux")
            .unwrap_err()
            .to_string();
        assert!(err.contains("missing-cap"), "{err}");
    }

    // ---- Full translation ----

    #[test]
    fn translates_control_into_ir() {
        let map = test_map();
        let ir = translate_deb(
            &sample_control(),
            sample_manifest(),
            &map,
            &TranslateOptions::default(),
        )
        .unwrap();

        assert_eq!(ir.source_format, "deb");
        assert_eq!(ir.name, "hello");
        assert_eq!(ir.version.epoch, Some(1));
        assert_eq!(ir.version.upstream, "2.3.4");
        assert_eq!(ir.version.revision.as_deref(), Some("5"));
        assert_eq!(ir.architecture, "x86_64");
        assert_eq!(ir.relations.depends.len(), 1);
        assert_eq!(ir.relations.depends[0].alternatives[0].name, "glibc");
        assert_eq!(ir.relations.depends[0].alternatives[0].source_name, "libc6");
        assert_eq!(ir.files.len(), 1);
        assert!(ir.scripts.is_empty());
        assert_eq!(
            ir.report.mapped_dependencies,
            vec![MappedDependency {
                from: "libc6".to_string(),
                to: "glibc".to_string()
            }]
        );
        assert!(ir.report.warnings.is_empty());
        assert!(ir.report.dropped.is_empty());
    }

    #[test]
    fn fails_on_unmapped_hard_dependency_by_default_and_allows_with_option() {
        let map = test_map();
        let mut control = sample_control();
        control.depends = Some("libc6 (>= 2.34), libunknown | libgtk-3-0".to_string());

        let err = translate_deb(
            &control,
            sample_manifest(),
            &map,
            &TranslateOptions::default(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("unmapped Debian package name"), "{err}");
        assert!(err.contains("libunknown"), "{err}");

        let ir = translate_deb(
            &control,
            sample_manifest(),
            &map,
            &TranslateOptions {
                allow_unmapped: true,
            },
        )
        .unwrap();
        let alt = &ir.relations.depends[1].alternatives[0];
        assert_eq!(alt.source_name, "libunknown");
        assert_eq!(alt.name, "libunknown");
        assert!(
            ir.report
                .warnings
                .iter()
                .any(|w| w.contains("libunknown") && w.contains("kept unchanged"))
        );
        // Known alternative in the same group is still mapped.
        assert_eq!(ir.relations.depends[1].alternatives[1].name, "gtk3");
    }

    #[test]
    fn maps_non_hard_relations_leniently_and_reports_weak_deps_dropped() {
        let map = test_map();
        let mut control = sample_control();
        control.depends = None;
        control.recommends = Some("libunknown, libgtk-3-0".to_string());
        control.suggests = Some("libfoo".to_string());
        control.provides = Some("hello-virtual (= 1.0)".to_string());
        control.conflicts = Some("old-hello".to_string());
        control.replaces = Some("old-hello".to_string());

        let ir = translate_deb(
            &control,
            sample_manifest(),
            &map,
            &TranslateOptions::default(),
        )
        .unwrap();

        // Weak deps stay in the IR, mapped where known.
        assert_eq!(ir.relations.recommends.len(), 2);
        assert_eq!(
            ir.relations.recommends[0].alternatives[0].name,
            "libunknown"
        );
        assert_eq!(ir.relations.recommends[1].alternatives[0].name, "gtk3");
        assert_eq!(ir.relations.suggests[0].alternatives[0].name, "libfoo");
        assert_eq!(
            ir.relations.provides[0].alternatives[0].name,
            "hello-virtual"
        );
        assert_eq!(ir.relations.conflicts[0].alternatives[0].name, "old-hello");
        assert_eq!(ir.relations.replaces[0].alternatives[0].name, "old-hello");

        assert!(
            ir.report
                .dropped
                .iter()
                .any(|d| d.starts_with("Recommends:"))
        );
        assert!(ir.report.dropped.iter().any(|d| d.starts_with("Suggests:")));
        assert!(
            ir.report
                .warnings
                .iter()
                .any(|w| w.contains("libunknown") && w.contains("Recommends"))
        );
    }

    #[test]
    fn warns_about_tilde_versions() {
        let map = test_map();
        let mut control = sample_control();
        control.version = "1.0~rc1-1".to_string();
        control.depends = Some("libc6 (>= 2.34~rc1)".to_string());
        control.recommends = Some("libgtk-3-0".to_string());

        let ir = translate_deb(
            &control,
            sample_manifest(),
            &map,
            &TranslateOptions::default(),
        )
        .unwrap();
        assert_eq!(ir.version.upstream, "1.0~rc1");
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
    fn rejects_unsupported_architecture_during_translation() {
        let map = test_map();
        let mut control = sample_control();
        control.architecture = "sparc".to_string();
        let err = translate_deb(
            &control,
            sample_manifest(),
            &map,
            &TranslateOptions::default(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("cannot translate architecture"), "{err}");
    }

    // ---- Maintainer scripts ----

    #[test]
    fn translates_debian_scripts_to_lifecycle_events() {
        let map = test_map();
        let mut control = sample_control();
        control.scripts = DebScripts {
            preinst: Some("#!/bin/sh\necho preinst \"$1\"\n".to_string()),
            postinst: Some(
                "#!/bin/bash\necho postinst \"$1\" \"$2\"\ndpkg --version >/dev/null || true\n"
                    .to_string(),
            ),
            prerm: Some("#!/bin/sh\necho prerm \"$1\"\n".to_string()),
            postrm: Some("#!/bin/sh\ncase \"$1\" in purge) echo purge ;; esac\n".to_string()),
        };

        let ir = translate_deb(
            &control,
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
                LifecycleEvent::PreRemove,
                LifecycleEvent::PostRemove,
                LifecycleEvent::PreUpgrade,
                LifecycleEvent::PostUpgrade,
            ]
        );

        let body = |event: LifecycleEvent| {
            ir.scripts
                .iter()
                .find(|script| script.event == event)
                .unwrap()
                .body
                .clone()
        };

        let pre_install = body(LifecycleEvent::PreInstall);
        assert!(
            pre_install
                .starts_with("/bin/sh -s -- install <<'PKGCONV_DEB_SCRIPT_EOF' || return $?\n"),
            "{pre_install}"
        );
        assert!(
            pre_install.contains("echo preinst \"$1\"\n"),
            "{pre_install}"
        );
        assert!(
            pre_install.ends_with("\nPKGCONV_DEB_SCRIPT_EOF\n"),
            "{pre_install}"
        );

        let post_install = body(LifecycleEvent::PostInstall);
        assert!(
            post_install.starts_with("/bin/bash -s -- configure <<"),
            "{post_install}"
        );
        assert!(post_install.contains("echo postinst"), "{post_install}");

        let pre_upgrade = body(LifecycleEvent::PreUpgrade);
        assert!(
            pre_upgrade.contains("/bin/sh -s -- upgrade \"$1\" <<"),
            "{pre_upgrade}"
        );
        assert!(
            pre_upgrade.contains("/bin/sh -s -- upgrade \"$2\" <<"),
            "{pre_upgrade}"
        );
        // dpkg calls old prerm before new preinst.
        let prerm_pos = pre_upgrade.find("echo prerm").unwrap();
        let preinst_pos = pre_upgrade.find("echo preinst").unwrap();
        assert!(prerm_pos < preinst_pos, "{pre_upgrade}");

        let post_upgrade = body(LifecycleEvent::PostUpgrade);
        assert!(
            post_upgrade.contains("/bin/sh -s -- upgrade \"$1\" <<"),
            "{post_upgrade}"
        );
        assert!(
            post_upgrade.contains("/bin/bash -s -- configure \"$2\" <<"),
            "{post_upgrade}"
        );
        // dpkg calls old postrm before new postinst configure.
        let postrm_pos = post_upgrade.find("echo purge").unwrap();
        let postinst_pos = post_upgrade.find("echo postinst").unwrap();
        assert!(postrm_pos < postinst_pos, "{post_upgrade}");

        assert!(body(LifecycleEvent::PreRemove).contains("/bin/sh -s -- remove <<"));
        assert!(body(LifecycleEvent::PostRemove).contains("/bin/sh -s -- remove <<"));

        assert!(
            ir.report
                .warnings
                .iter()
                .any(|w| w.contains("maintainer scripts were translated"))
        );
        assert!(
            ir.report
                .warnings
                .iter()
                .any(|w| w.contains("postrm purge") && w.contains("not run"))
        );
        assert!(
            ir.report
                .warnings
                .iter()
                .any(|w| w.contains("postinst") && w.contains("dpkg"))
        );
    }

    #[test]
    fn rejects_unsupported_maintainer_script_interpreter() {
        let map = test_map();
        let mut control = sample_control();
        control.scripts.preinst = Some("#!/usr/bin/python3\nprint('hi')\n".to_string());

        let err = translate_deb(
            &control,
            sample_manifest(),
            &map,
            &TranslateOptions::default(),
        )
        .unwrap_err();
        let text = format!("{err:#}");
        assert!(
            text.contains("failed to translate maintainer scripts"),
            "{text}"
        );
        assert!(text.contains("unsupported interpreter"), "{text}");
        assert!(text.contains("python3"), "{text}");
    }

    #[test]
    fn handles_script_without_trailing_newline_or_shebang() {
        let map = test_map();
        let mut control = sample_control();
        control.scripts.postinst = Some("echo configured".to_string());

        let ir = translate_deb(
            &control,
            sample_manifest(),
            &map,
            &TranslateOptions::default(),
        )
        .unwrap();
        let post_install = ir
            .scripts
            .iter()
            .find(|script| script.event == LifecycleEvent::PostInstall)
            .unwrap();
        assert_eq!(
            post_install.body,
            "/bin/sh -s -- configure <<'PKGCONV_DEB_SCRIPT_EOF' || return $?\n\
             echo configured\n\
             PKGCONV_DEB_SCRIPT_EOF\n"
        );
    }

    #[test]
    fn preserves_shell_flags_from_shebang() {
        let map = test_map();
        let mut control = sample_control();
        control.scripts.postinst = Some("#!/bin/sh -e\necho hi\n".to_string());
        control.scripts.prerm = Some("#!/usr/bin/env -S bash -eu\nexit 0\n".to_string());

        let ir = translate_deb(
            &control,
            sample_manifest(),
            &map,
            &TranslateOptions::default(),
        )
        .unwrap();
        let body = |event: LifecycleEvent| {
            ir.scripts
                .iter()
                .find(|script| script.event == event)
                .unwrap()
                .body
                .clone()
        };
        assert!(
            body(LifecycleEvent::PostInstall).starts_with("/bin/sh -e -s -- configure <<"),
            "{}",
            body(LifecycleEvent::PostInstall)
        );
        assert!(
            body(LifecycleEvent::PreRemove).starts_with("/bin/bash -eu -s -- remove <<"),
            "{}",
            body(LifecycleEvent::PreRemove)
        );
    }

    #[test]
    fn picks_heredoc_delimiter_not_present_in_script() {
        // Matching text inside a longer line is harmless; only an exact line
        // would terminate the heredoc early.
        assert_eq!(
            heredoc_delimiter("echo PKGCONV_DEB_SCRIPT_EOF\n"),
            "PKGCONV_DEB_SCRIPT_EOF"
        );
        let body = "PKGCONV_DEB_SCRIPT_EOF\n";
        assert_eq!(heredoc_delimiter(body), "PKGCONV_DEB_SCRIPT_EOF_1");
        let body = "PKGCONV_DEB_SCRIPT_EOF\nPKGCONV_DEB_SCRIPT_EOF_1\n";
        assert_eq!(heredoc_delimiter(body), "PKGCONV_DEB_SCRIPT_EOF_2");
    }
}

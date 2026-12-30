//! Intermediate representation (IR) shared by all package readers/writers.
//!
//! Readers normalize their format-specific metadata into [`PackageIR`];
//! writers consume the IR plus the extracted rootfs. All types are
//! `serde`-serializable so the IR can be dumped as JSON for debugging.
#![allow(dead_code)] // Wired into the conversion pipeline in upcoming steps.

use serde::{Deserialize, Serialize};

use crate::rootfs::ManifestEntry;

/// Canonical, format-neutral package description produced by a reader and
/// consumed by a writer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageIR {
    /// Reader format that produced this IR (e.g. `"deb"`).
    pub source_format: String,
    /// Package name.
    pub name: String,
    /// Parsed version (epoch + upstream + packaging revision + raw text).
    pub version: Version,
    /// Canonical architecture (e.g. `amd64` was already mapped to `x86_64`).
    pub architecture: String,
    /// Description, possibly multi-line.
    pub description: Option<String>,
    /// Maintainer name and email.
    pub maintainer: Option<String>,
    /// Upstream homepage URL.
    pub homepage: Option<String>,
    /// Archive section, e.g. `utils`.
    pub section: Option<String>,
    /// Archive priority, e.g. `optional`.
    pub priority: Option<String>,
    /// License identifier/expression (e.g. `MIT`, `GPL-3.0-or-later`), if present.
    #[serde(default)]
    pub license: Option<String>,
    /// Dependencies and other package relationships.
    pub relations: PackageRelations,
    /// Lifecycle scripts modeled as events.
    pub scripts: Vec<LifecycleScript>,
    /// File manifest of the unpacked payload.
    pub files: Vec<ManifestEntry>,
    /// Normalized relative paths of configuration files (`conffiles` / `backup` / `%config`).
    #[serde(default)]
    pub config_files: Vec<String>,
    /// Warnings, dropped data, and dependency mappings from conversion.
    pub report: ConversionReport,
}

/// A parsed package version, preserving both its parts and original text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Version {
    /// Epoch number (Debian `epoch:` prefix), if present.
    pub epoch: Option<u32>,
    /// Upstream version (without epoch and packaging revision).
    pub upstream: String,
    /// Packaging revision (Debian part after the last `-`), if present.
    pub revision: Option<String>,
    /// Original version string exactly as written in the source package.
    pub raw: String,
}

/// Version comparison operator in a dependency constraint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionOp {
    /// Strictly less than (`<` in Debian `<<`, also pacman `<`).
    Lt,
    /// Less than or equal (`<=`).
    Le,
    /// Exactly equal (`=`).
    Eq,
    /// Greater than or equal (`>=`).
    Ge,
    /// Strictly greater than (`>` in Debian `>>`, also pacman `>`).
    Gt,
}

impl VersionOp {
    /// Operator text used when rendering dependency strings.
    pub fn as_str(self) -> &'static str {
        match self {
            VersionOp::Lt => "<",
            VersionOp::Le => "<=",
            VersionOp::Eq => "=",
            VersionOp::Ge => ">=",
            VersionOp::Gt => ">",
        }
    }
}

/// A version constraint such as `>= 2.34`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionConstraint {
    /// Comparison operator.
    pub op: VersionOp,
    /// Version the dependency is compared against.
    pub version: Version,
}

/// One concrete package alternative inside an [`DependencyGroup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dependency {
    /// Package name in the target namespace (after dependency mapping).
    pub name: String,
    /// Package name as written in the source package (Debian).
    pub source_name: String,
    /// Optional version constraint.
    pub constraint: Option<VersionConstraint>,
}

/// A comma-separated dependency entry, possibly with `|` alternatives.
/// Example: `libgtk-3-0 | libgtk-4-1 (>= 4.0)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyGroup {
    /// Alternative packages; installing any one satisfies the entry.
    pub alternatives: Vec<Dependency>,
    /// Original text of this comma-separated entry, preserved for reports.
    pub raw: String,
}

/// All relationship fields of a package, grouped by meaning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PackageRelations {
    /// Hard runtime dependencies.
    pub depends: Vec<DependencyGroup>,
    /// Dependencies required before installation.
    pub pre_depends: Vec<DependencyGroup>,
    /// Weak dependencies (`Recommends`). Kept in IR for future writers.
    pub recommends: Vec<DependencyGroup>,
    /// Weak dependencies (`Suggests`). Kept in IR for future writers.
    pub suggests: Vec<DependencyGroup>,
    /// Packages that conflict with this one.
    pub conflicts: Vec<DependencyGroup>,
    /// Packages that must be configured before this one.
    pub breaks: Vec<DependencyGroup>,
    /// Virtual capabilities provided by this package.
    pub provides: Vec<DependencyGroup>,
    /// Packages this one replaces (Debian `Replaces` -> RPM `Obsoletes`).
    pub replaces: Vec<DependencyGroup>,
}

/// Lifecycle event a maintainer script attaches to.
/// Script bodies are modeled per event; they are never blindly copied between
/// formats because their arguments and semantics differ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleEvent {
    /// Before installing or upgrading (Debian `preinst` `install`/`upgrade`).
    PreInstall,
    /// After installing or upgrading (Debian `postinst` `configure`).
    PostInstall,
    /// Before removing (Debian `prerm`).
    PreRemove,
    /// After removing (Debian `postrm`).
    PostRemove,
    /// Before upgrading an existing install.
    PreUpgrade,
    /// After upgrading an existing install.
    PostUpgrade,
    /// Old package's pre-removal script, run while it is being upgraded.
    PreRemoveOnUpgrade,
    /// Old package's post-removal script, run while it is being upgraded.
    PostRemoveOnUpgrade,
}

/// A script attached to a lifecycle event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LifecycleScript {
    /// Which lifecycle moment triggers the script.
    pub event: LifecycleEvent,
    /// Shell body executed for the event (for example, an Arch `.INSTALL` function body).
    pub body: String,
}

/// Things the converter noticed, dropped, or mapped while building the IR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ConversionReport {
    /// Warnings about lossy or uncertain translations.
    pub warnings: Vec<String>,
    /// Fields or values intentionally dropped.
    pub dropped: Vec<String>,
    /// Source package names successfully resolved through the dependency map.
    pub mapped_dependencies: Vec<MappedDependency>,
}

/// One dependency name mapping recorded for the conversion report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MappedDependency {
    /// Debian package name.
    pub from: String,
    /// Mapped canonical/target package name.
    pub to: String,
}

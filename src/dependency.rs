//! Shared dependency-name mapping.
//!
//! `dependency-map.json` is layered so each conversion direction can reuse the
//! same canonical capability names:
//!
//! ```text
//! source profile package name -> canonical capability -> target package name
//! ```
//!
//! For example, `.deb` (`debian-bookworm`) maps `libc6` to `c-library`, and
//! the `archlinux` target maps `c-library` to `glibc`. The reverse conversion
//! uses the `archlinux` source profile (`glibc` -> `c-library`) and the
//! `debian-bookworm` target (`c-library` -> `libc6`).
#![allow(dead_code)] // Some profile accessors are used by tests/future directions.

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail};
use serde::Deserialize;

/// Built-in Debian source/target profile name.
pub const PROFILE_DEBIAN_BOOKWORM: &str = "debian-bookworm";
/// Built-in Arch source/target profile name.
pub const PROFILE_ARCHLINUX: &str = "archlinux";
/// Built-in RPM (Fedora) source/target profile name.
pub const PROFILE_FEDORA_40: &str = "fedora-40";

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
            include_str!("../dependency-map.json"),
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
        // Debian and Ubuntu renamed many libraries with a `t64` suffix during
        // the 64-bit time_t transition (`libssl3` -> `libssl3t64`).
        let capability = self.source_to_canonical.get(source_name).or_else(|| {
            let base = source_name.strip_suffix("t64")?;
            self.source_to_canonical.get(base)
        })?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_t64_library_renames() {
        let map = DependencyMap::builtin(PROFILE_DEBIAN_BOOKWORM, PROFILE_ARCHLINUX).unwrap();
        assert_eq!(map.resolve("libssl3t64"), map.resolve("libssl3"));
        assert!(map.resolve("libssl3t64").is_some());
    }
}

//! Parser for the `control.tar.*` member of a `.deb` package.
//!
//! The control tarball contains:
//! - `control`: deb822-style package metadata (required)
//! - optional maintainer scripts: `preinst`, `postinst`, `prerm`, `postrm`, `config`
//! - other metadata files such as `md5sums`, `conffiles`, `triggers`, ...
//!
//! Milestone 1 only handles packages **without** maintainer scripts, so this
//! module fails with a clear error if any of those scripts are present.
#![allow(dead_code)] // Wired into the conversion pipeline in upcoming steps.

use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, bail};

/// Names of Debian maintainer scripts in `control.tar.*`.
/// Their presence makes a package out of scope for Milestone 1.
const MAINTAINER_SCRIPTS: &[&str] = &["preinst", "postinst", "prerm", "postrm", "config"];

/// Package metadata parsed from the `control` file (deb822 format).
///
/// Relationship fields are kept as raw strings for now; dependency parsing and
/// translation happen in a later step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DebControl {
    /// Package name, e.g. `hello`.
    pub package: String,
    /// Debian version, e.g. `1:2.3.4-1`.
    pub version: String,
    /// Debian architecture, e.g. `amd64` or `all`.
    pub architecture: String,
    /// Maintainer name and email.
    pub maintainer: Option<String>,
    /// Description (short summary + optional extended lines joined with `\n`).
    pub description: Option<String>,
    /// Upstream project URL.
    pub homepage: Option<String>,
    /// Archive section, e.g. `utils`.
    pub section: Option<String>,
    /// Archive priority, e.g. `optional`.
    pub priority: Option<String>,
    /// Raw `Depends` field.
    pub depends: Option<String>,
    /// Raw `Pre-Depends` field.
    pub pre_depends: Option<String>,
    /// Raw `Recommends` field.
    pub recommends: Option<String>,
    /// Raw `Suggests` field.
    pub suggests: Option<String>,
    /// Raw `Conflicts` field.
    pub conflicts: Option<String>,
    /// Raw `Breaks` field.
    pub breaks: Option<String>,
    /// Raw `Provides` field.
    pub provides: Option<String>,
    /// Raw `Replaces` field.
    pub replaces: Option<String>,
}

/// Reads the uncompressed `control.tar` bytes, extracts metadata, and rejects
/// packages that ship maintainer scripts.
pub fn parse_control_tar(control_tar: &[u8]) -> Result<DebControl> {
    let mut archive = tar::Archive::new(control_tar);

    let mut control_text: Option<String> = None;
    let mut scripts_found: Vec<String> = Vec::new();

    // Walk every entry in the control tarball.
    for entry_result in archive
        .entries()
        .context("failed to read entries of control tarball")?
    {
        let mut entry = entry_result.context("failed to read a control tarball entry")?;

        // Some tarballs store paths as `./control`, others as `control`.
        // Normalize to a plain relative name for matching.
        let path = entry
            .path()
            .context("control tarball entry has an invalid path")?;
        let name = normalize_tar_path(&path);

        if name == "control" {
            let mut text = String::new();
            entry
                .read_to_string(&mut text)
                .context("`control` file is not valid UTF-8")?;
            control_text = Some(text);
        } else if MAINTAINER_SCRIPTS.contains(&name.as_str()) {
            // Remember all scripts so the error can list every offender.
            scripts_found.push(name);
        }
        // Other metadata files (md5sums, conffiles, ...) are ignored for now.
    }

    // Milestone 1 rule: do not try to translate maintainer scripts.
    if !scripts_found.is_empty() {
        bail!(
            "package contains unsupported maintainer script(s): {} \
             (Milestone 1 only supports packages without scripts)",
            scripts_found.join(", ")
        );
    }

    let control_text = control_text.context("control tarball has no `control` file")?;
    parse_control(&control_text)
}

/// Parses the deb822 text of a `control` file into [`DebControl`].
///
/// deb822 rules used here:
/// - fields look like `Name: value` (names are case-insensitive)
/// - lines starting with a space or tab continue the previous field
/// - a blank line ends the stanza
pub fn parse_control(text: &str) -> Result<DebControl> {
    // Preserve field order in a Vec of (lowercase_name, value) pairs.
    let mut fields: Vec<(String, String)> = Vec::new();

    for raw_line in text.lines() {
        // Tolerate CRLF line endings from older packages.
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);

        if line.trim().is_empty() {
            // A blank line separates stanzas; the `control` file has one stanza.
            if !fields.is_empty() {
                break;
            }
            continue;
        }

        if line.starts_with(' ') || line.starts_with('\t') {
            // Continuation line: belongs to the previous field.
            let Some((_, value)) = fields.last_mut() else {
                bail!("continuation line before any field: {line:?}");
            };
            value.push('\n');
            value.push_str(line.trim_start());
        } else {
            // Regular `Name: value` line.
            let Some((name, value)) = line.split_once(':') else {
                bail!("invalid control line (missing ':'): {line:?}");
            };
            let name = name.trim().to_ascii_lowercase();
            if name.is_empty() {
                bail!("control field has an empty name: {line:?}");
            }
            fields.push((name, value.trim().to_string()));
        }
    }

    // Returns the value for a field name, removing it so we can detect which
    // required fields were missing afterwards.
    let mut take = |name: &str| -> Option<String> {
        let pos = fields.iter().position(|(n, _)| n == name)?;
        Some(fields.remove(pos).1)
    };

    // Required fields must exist and be non-empty.
    let package = take("package").filter(|v| !v.is_empty());
    let version = take("version").filter(|v| !v.is_empty());
    let architecture = take("architecture").filter(|v| !v.is_empty());

    let mut missing = Vec::new();
    if package.is_none() {
        missing.push("Package");
    }
    if version.is_none() {
        missing.push("Version");
    }
    if architecture.is_none() {
        missing.push("Architecture");
    }
    if !missing.is_empty() {
        bail!(
            "control file is missing required field(s): {}",
            missing.join(", ")
        );
    }

    // All required fields are known to be Some here.
    let package = package.unwrap();
    let version = version.unwrap();
    let architecture = architecture.unwrap();

    Ok(DebControl {
        package,
        version,
        architecture,
        maintainer: take("maintainer"),
        description: take("description"),
        homepage: take("homepage"),
        section: take("section"),
        priority: take("priority"),
        depends: take("depends"),
        pre_depends: take("pre-depends"),
        recommends: take("recommends"),
        suggests: take("suggests"),
        conflicts: take("conflicts"),
        breaks: take("breaks"),
        provides: take("provides"),
        replaces: take("replaces"),
    })
}

/// Converts a tar entry path into a plain relative name.
/// Strips a leading `./` or `/` so `./control` and `control` match.
fn normalize_tar_path(path: &Path) -> String {
    let text = path.to_string_lossy();
    text.trim_start_matches("./")
        .trim_start_matches('/')
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a tar archive in memory from `(path, contents)` pairs.
    fn build_tar(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (path, data) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_mtime(0);
            header.set_entry_type(tar::EntryType::Regular);
            header.set_cksum();
            builder.append_data(&mut header, path, *data).unwrap();
        }
        builder.into_inner().unwrap()
    }

    const SAMPLE_CONTROL: &str = "\
Package: hello
Version: 1:2.3.4-1
Architecture: amd64
Maintainer: Ada Lovelace <ada@example.com>
Homepage: https://example.com/hello
Section: utils
Priority: optional
Depends: libc6 (>= 2.34), libgtk-3-0 | libgtk-4-1
Pre-Depends: dpkg (>= 1.15)
Recommends: foo
Suggests: bar
Conflicts: old-hello
Breaks: broken-pkg
Provides: hello-virtual
Replaces: old-hello
Description: Greeting program
 This is the long description.
 .
 It has multiple lines.
";

    #[test]
    fn parses_full_control_file() {
        let control = parse_control(SAMPLE_CONTROL).unwrap();

        assert_eq!(control.package, "hello");
        assert_eq!(control.version, "1:2.3.4-1");
        assert_eq!(control.architecture, "amd64");
        assert_eq!(
            control.maintainer.as_deref(),
            Some("Ada Lovelace <ada@example.com>")
        );
        assert_eq!(
            control.homepage.as_deref(),
            Some("https://example.com/hello")
        );
        assert_eq!(control.section.as_deref(), Some("utils"));
        assert_eq!(control.priority.as_deref(), Some("optional"));
        assert_eq!(
            control.depends.as_deref(),
            Some("libc6 (>= 2.34), libgtk-3-0 | libgtk-4-1")
        );
        assert_eq!(control.pre_depends.as_deref(), Some("dpkg (>= 1.15)"));
        assert_eq!(control.recommends.as_deref(), Some("foo"));
        assert_eq!(control.suggests.as_deref(), Some("bar"));
        assert_eq!(control.conflicts.as_deref(), Some("old-hello"));
        assert_eq!(control.breaks.as_deref(), Some("broken-pkg"));
        assert_eq!(control.provides.as_deref(), Some("hello-virtual"));
        assert_eq!(control.replaces.as_deref(), Some("old-hello"));
        assert_eq!(
            control.description.as_deref(),
            Some("Greeting program\nThis is the long description.\n.\nIt has multiple lines.")
        );
    }

    #[test]
    fn field_names_are_case_insensitive_and_crlf_is_accepted() {
        let text = "PACKAGE: foo\r\nVERSION: 1.0\r\nArchitecture: all\r\n";
        let control = parse_control(text).unwrap();
        assert_eq!(control.package, "foo");
        assert_eq!(control.version, "1.0");
        assert_eq!(control.architecture, "all");
        assert_eq!(control.description, None);
    }

    #[test]
    fn rejects_missing_required_fields() {
        let err = parse_control("Package: foo\nArchitecture: amd64\n")
            .unwrap_err()
            .to_string();
        assert!(err.contains("missing required field(s): Version"), "{err}");
    }

    #[test]
    fn rejects_invalid_line_without_colon() {
        let err = parse_control("Package: foo\nthis is not a field\n")
            .unwrap_err()
            .to_string();
        assert!(err.contains("missing ':'"), "{err}");
    }

    #[test]
    fn parses_control_out_of_control_tar() {
        let tar = build_tar(&[
            ("./control", SAMPLE_CONTROL.as_bytes()),
            ("./md5sums", b"deadbeef  usr/bin/hello\n"),
        ]);

        let control = parse_control_tar(&tar).unwrap();
        assert_eq!(control.package, "hello");
        assert_eq!(control.architecture, "amd64");
    }

    #[test]
    fn rejects_maintainer_scripts() {
        let tar = build_tar(&[
            ("./control", SAMPLE_CONTROL.as_bytes()),
            ("./postinst", b"#!/bin/sh\necho hi\n"),
            ("./preinst", b"#!/bin/sh\nexit 0\n"),
        ]);

        let err = parse_control_tar(&tar).unwrap_err().to_string();
        assert!(err.contains("unsupported maintainer script"), "{err}");
        assert!(err.contains("postinst"), "{err}");
        assert!(err.contains("preinst"), "{err}");
    }

    #[test]
    fn rejects_control_tar_without_control_file() {
        let tar = build_tar(&[("./md5sums", b"")]);
        let err = parse_control_tar(&tar).unwrap_err().to_string();
        assert!(err.contains("no `control` file"), "{err}");
    }
}

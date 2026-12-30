//! Parser for the `control.tar.*` member of a `.deb` package.
//!
//! The control tarball contains:
//! - `control`: deb822-style package metadata (required)
//! - optional maintainer scripts: `preinst`, `postinst`, `prerm`, `postrm`, `config`
//! - other metadata files such as `md5sums`, `conffiles`, `triggers`, ...
//!
//! The shell maintainer scripts (`preinst`, `postinst`, `prerm`, `postrm`) are
//! extracted as raw text and later translated into Arch lifecycle hooks.
//! The debconf `config` script has no Arch equivalent, so packages shipping one
//! are still rejected with a clear error.
#![allow(dead_code)] // Wired into the conversion pipeline in upcoming steps.

use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, bail};

/// Raw Debian maintainer scripts extracted from `control.tar.*`.
///
/// Bodies are kept verbatim (including their shebang line); format-specific
/// action mapping happens during translation into the IR.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DebScripts {
    /// Before installation or upgrade.
    pub preinst: Option<String>,
    /// After installation or upgrade.
    pub postinst: Option<String>,
    /// Before removal or upgrade.
    pub prerm: Option<String>,
    /// After removal or upgrade.
    pub postrm: Option<String>,
}

impl DebScripts {
    /// Returns true when no maintainer script is present.
    pub fn is_empty(&self) -> bool {
        self.preinst.is_none()
            && self.postinst.is_none()
            && self.prerm.is_none()
            && self.postrm.is_none()
    }
}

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
    /// Maintainer scripts shipped in the control tarball.
    pub scripts: DebScripts,
    /// Normalized relative paths listed in `conffiles` (no leading `/`).
    pub conffiles: Vec<String>,
}

/// Reads the uncompressed `control.tar` bytes and extracts metadata plus
/// maintainer scripts.
pub fn parse_control_tar(control_tar: &[u8]) -> Result<DebControl> {
    let mut archive = tar::Archive::new(control_tar);

    let mut control_text: Option<String> = None;
    let mut scripts = DebScripts::default();
    let mut conffiles: Vec<String> = Vec::new();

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

        match name.as_str() {
            "control" => {
                let mut text = String::new();
                entry
                    .read_to_string(&mut text)
                    .context("`control` file is not valid UTF-8")?;
                control_text = Some(text);
            }
            "config" => {
                // Debconf configuration scripts are tied to Debian's debconf
                // database and cannot be translated into Arch lifecycle hooks.
                bail!(
                    "package contains a debconf `config` maintainer script, \
                     which has no Arch equivalent and cannot be translated"
                );
            }
            "preinst" | "postinst" | "prerm" | "postrm" => {
                // Control scripts must be regular files; reject symlinks or
                // directories masquerading under a maintainer-script name.
                if !entry.header().entry_type().is_file() {
                    bail!("maintainer script `{name}` is not a regular file");
                }
                let mut body = String::new();
                entry
                    .read_to_string(&mut body)
                    .with_context(|| format!("`{name}` maintainer script is not valid UTF-8"))?;

                let slot = match name.as_str() {
                    "preinst" => &mut scripts.preinst,
                    "postinst" => &mut scripts.postinst,
                    "prerm" => &mut scripts.prerm,
                    "postrm" => &mut scripts.postrm,
                    _ => unreachable!("matched maintainer script name"),
                };
                if slot.replace(body).is_some() {
                    bail!("control tarball contains duplicate `{name}` maintainer script");
                }
            }
            "conffiles" => {
                if !entry.header().entry_type().is_file() {
                    bail!("control `conffiles` entry is not a regular file");
                }
                let mut text = String::new();
                entry
                    .read_to_string(&mut text)
                    .context("`conffiles` file is not valid UTF-8")?;
                for raw_line in text.lines() {
                    let line = raw_line.trim();
                    if line.is_empty() {
                        continue;
                    }
                    let normalized = line.trim_start_matches('/').trim_start_matches("./");
                    if !normalized.is_empty() {
                        conffiles.push(normalized.to_string());
                    }
                }
            }
            // Other metadata files (md5sums, triggers, ...) are ignored for now.
            _ => {}
        }
    }

    let control_text = control_text.context("control tarball has no `control` file")?;
    let mut control = parse_control(&control_text)?;
    control.scripts = scripts;
    control.conffiles = conffiles;
    Ok(control)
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
        // `parse_control` only reads the deb822 text; scripts and conffiles
        // are added by `parse_control_tar` from other tarball entries.
        scripts: DebScripts::default(),
        conffiles: Vec::new(),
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
    fn parses_maintainer_scripts_from_control_tar() {
        let tar = build_tar(&[
            ("./control", SAMPLE_CONTROL.as_bytes()),
            ("./postinst", b"#!/bin/sh\necho hi\n"),
            ("./preinst", b"#!/bin/sh\nexit 0\n"),
            ("./prerm", b"#!/bin/sh\necho bye\n"),
            ("./postrm", b"#!/bin/sh\necho gone\n"),
        ]);

        let control = parse_control_tar(&tar).unwrap();
        assert_eq!(control.package, "hello");
        assert_eq!(
            control.scripts.preinst.as_deref(),
            Some("#!/bin/sh\nexit 0\n")
        );
        assert_eq!(
            control.scripts.postinst.as_deref(),
            Some("#!/bin/sh\necho hi\n")
        );
        assert_eq!(
            control.scripts.prerm.as_deref(),
            Some("#!/bin/sh\necho bye\n")
        );
        assert_eq!(
            control.scripts.postrm.as_deref(),
            Some("#!/bin/sh\necho gone\n")
        );
        assert!(!control.scripts.is_empty());
    }

    #[test]
    fn rejects_debconf_config_script() {
        let tar = build_tar(&[
            ("./control", SAMPLE_CONTROL.as_bytes()),
            ("./config", b"#!/bin/sh\necho configure\n"),
        ]);

        let err = parse_control_tar(&tar).unwrap_err().to_string();
        assert!(err.contains("debconf `config`"), "{err}");
        assert!(err.contains("no Arch equivalent"), "{err}");
    }

    #[test]
    fn rejects_duplicate_maintainer_script() {
        let tar = build_tar(&[
            ("./control", SAMPLE_CONTROL.as_bytes()),
            ("./postinst", b"#!/bin/sh\necho one\n"),
            ("./postinst", b"#!/bin/sh\necho two\n"),
        ]);

        let err = parse_control_tar(&tar).unwrap_err().to_string();
        assert!(err.contains("duplicate `postinst`"), "{err}");
    }

    #[test]
    fn rejects_control_tar_without_control_file() {
        let tar = build_tar(&[("./md5sums", b"")]);
        let err = parse_control_tar(&tar).unwrap_err().to_string();
        assert!(err.contains("no `control` file"), "{err}");
    }
}

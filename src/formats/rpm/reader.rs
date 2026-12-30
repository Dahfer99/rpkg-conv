//! Reader for RPM packages (`.rpm`).
//!
//! Metadata is queried with `rpm -qp --json --dbpath <tempdir>` (a temporary
//! RPM database path avoids transaction-lock warnings and never modifies the
//! system database). The payload is extracted as uncompressed `newc` cpio
//! bytes with `rpm2cpio`. The cpio bytes are unpacked by
//! [`crate::rootfs::unpack_rpm_cpio`], which applies the same path and link
//! safety checks as the other payload unpackers.
//!
//! Standard shell scriptlets (`%pre`, `%post`, `%preun`, `%postun`) are
//! extracted as UTF-8 text (never executed during conversion). Advanced
//! scriptlet/trigger tags (`%pretrans`, `%posttrans`, triggers, file triggers,
//! `%verifyscript`) are still rejected with a clear error.
#![allow(dead_code)] // Some helpers are used by tests / future steps.

use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, bail};
use serde_json::Value;

/// One RPM relationship entry (`Requires`, `Provides`, `Conflicts`, ...).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpmRelation {
    /// Capability/package name as written in the RPM header.
    pub name: String,
    /// Raw RPM sense flags (for example `12` means `>=`).
    pub flags: u32,
    /// EVR version string, empty when the relation is unversioned.
    pub version: String,
}

/// Standard RPM lifecycle scriptlets and their optional `*prog` interpreters.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RpmScripts {
    /// `%pre` scriptlet body.
    pub prein: Option<String>,
    /// `%post` scriptlet body.
    pub postin: Option<String>,
    /// `%preun` scriptlet body.
    pub preun: Option<String>,
    /// `%postun` scriptlet body.
    pub postun: Option<String>,
    /// `%pre` interpreter (`Preinprog`), if specified.
    pub prein_prog: Option<String>,
    /// `%post` interpreter (`Postinprog`), if specified.
    pub postin_prog: Option<String>,
    /// `%preun` interpreter (`Preunprog`), if specified.
    pub preun_prog: Option<String>,
    /// `%postun` interpreter (`Postunprog`), if specified.
    pub postun_prog: Option<String>,
}

impl RpmScripts {
    /// Returns true when no standard scriptlets are present.
    pub fn is_empty(&self) -> bool {
        self.prein.is_none()
            && self.postin.is_none()
            && self.preun.is_none()
            && self.postun.is_none()
    }
}

/// Package metadata parsed from `rpm -qp --json`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RpmMetadata {
    /// Package name (required).
    pub name: String,
    /// Optional RPM epoch.
    pub epoch: Option<u32>,
    /// RPM version (required).
    pub version: String,
    /// RPM release (required).
    pub release: String,
    /// RPM architecture, e.g. `x86_64` or `noarch` (required).
    pub arch: String,
    /// One-line summary.
    pub summary: Option<String>,
    /// Multi-line description.
    pub description: Option<String>,
    /// Homepage URL.
    pub url: Option<String>,
    /// Packager name and email.
    pub packager: Option<String>,
    /// License expression/metadata.
    pub license: Option<String>,
    /// RPM group metadata.
    pub group: Option<String>,
    /// Hard runtime requirements.
    pub requires: Vec<RpmRelation>,
    /// Capabilities provided by the package.
    pub provides: Vec<RpmRelation>,
    /// Package conflicts.
    pub conflicts: Vec<RpmRelation>,
    /// Obsoleted packages (maps to IR `replaces`).
    pub obsoletes: Vec<RpmRelation>,
    /// Weak recommendations (`Recommends`).
    pub recommends: Vec<RpmRelation>,
    /// Weak suggestions (`Suggests`).
    pub suggests: Vec<RpmRelation>,
    /// Standard lifecycle scriptlets (`%pre`, `%post`, `%preun`, `%postun`).
    pub scripts: RpmScripts,
    /// Normalized relative paths marked `%config` in the RPM header.
    pub config_files: Vec<String>,
    /// Per-file header metadata that conversion cannot preserve.
    pub unpreserved: Vec<String>,
}

/// RPM metadata plus the uncompressed cpio payload.
#[derive(Debug)]
pub struct RpmPackage {
    /// Parsed RPM header metadata.
    pub metadata: RpmMetadata,
    /// Uncompressed `newc`/`crc` cpio bytes from `rpm2cpio`.
    pub payload_cpio: Vec<u8>,
}

/// Opens an RPM file, reads its metadata, and extracts its cpio payload.
pub fn read_rpm_package(path: &Path) -> Result<RpmPackage> {
    let metadata = read_rpm_metadata(path)?;
    let payload_cpio = extract_rpm_payload(path)?;
    Ok(RpmPackage {
        metadata,
        payload_cpio,
    })
}

/// Reads and parses RPM header metadata using `rpm -qp --json`.
pub fn read_rpm_metadata(path: &Path) -> Result<RpmMetadata> {
    // A private empty RPM database directory keeps rpm from trying to lock the
    // system database (which emits noisy errors for non-root users).
    let db_dir =
        tempfile::tempdir().context("failed to create temporary rpm database directory")?;
    let output = Command::new("rpm")
        .arg("--dbpath")
        .arg(db_dir.path())
        .arg("-qp")
        .arg("--json")
        .arg(path)
        .output()
        .context("failed to run `rpm` (is rpm installed and available in PATH?)")?;

    if !output.status.success() {
        bail!(
            "`rpm` failed with status {} reading {}\nstdout:\n{}\nstderr:\n{}",
            output.status,
            path.display(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let text =
        std::str::from_utf8(&output.stdout).context("`rpm --json` output is not valid UTF-8")?;
    parse_rpm_json(text)
        .with_context(|| format!("failed to parse RPM metadata of {}", path.display()))
}

/// Extracts the uncompressed cpio payload using `rpm2cpio`.
pub fn extract_rpm_payload(path: &Path) -> Result<Vec<u8>> {
    let output = Command::new("rpm2cpio")
        .arg(path)
        .output()
        .context("failed to run `rpm2cpio` (is rpm2cpio installed and available in PATH?)")?;

    if !output.status.success() {
        bail!(
            "`rpm2cpio` failed with status {} reading {}\nstdout:\n{}\nstderr:\n{}",
            output.status,
            path.display(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    if output.stdout.is_empty() {
        bail!(
            "`rpm2cpio` produced an empty payload for {}",
            path.display()
        );
    }
    Ok(output.stdout)
}

/// Parses the JSON printed by `rpm -qp --json` into [`RpmMetadata`].
pub fn parse_rpm_json(json: &str) -> Result<RpmMetadata> {
    let value: Value = serde_json::from_str(json).context("invalid JSON from rpm")?;
    let object = match &value {
        Value::Object(map) => map,
        Value::Array(items) if items.len() == 1 => items[0]
            .as_object()
            .context("rpm JSON array element is not an object")?,
        _ => bail!("unexpected `rpm --json` output shape (expected one package object)"),
    };

    reject_unsupported_scriptlets(object)?;

    let name = required_string(object, "Name")?;
    let version = required_string(object, "Version")?;
    let release = required_string(object, "Release")?;
    let arch = required_string(object, "Arch")?;
    let scripts = RpmScripts {
        prein: optional_string(object, "Prein"),
        postin: optional_string(object, "Postin"),
        preun: optional_string(object, "Preun"),
        postun: optional_string(object, "Postun"),
        prein_prog: optional_string(object, "Preinprog"),
        postin_prog: optional_string(object, "Postinprog"),
        preun_prog: optional_string(object, "Preunprog"),
        postun_prog: optional_string(object, "Postunprog"),
    };

    let (unpreserved, config_files) = unpreserved_file_metadata(object)?;

    Ok(RpmMetadata {
        scripts,
        config_files,
        unpreserved,
        name,
        epoch: optional_u32(object, "Epoch")?,
        version,
        release,
        arch,
        summary: optional_string(object, "Summary"),
        description: optional_string(object, "Description"),
        url: optional_string(object, "Url"),
        packager: optional_string(object, "Packager"),
        license: optional_string(object, "License"),
        group: optional_string(object, "Group"),
        requires: parse_relations(
            object,
            "Requirename",
            "Requireflags",
            "Requireversion",
            "Requires",
        )?,
        provides: parse_relations(
            object,
            "Providename",
            "Provideflags",
            "Provideversion",
            "Provides",
        )?,
        conflicts: parse_relations(
            object,
            "Conflictname",
            "Conflictflags",
            "Conflictversion",
            "Conflicts",
        )?,
        obsoletes: parse_relations(
            object,
            "Obsoletename",
            "Obsoleteflags",
            "Obsoleteversion",
            "Obsoletes",
        )?,
        recommends: parse_relations(
            object,
            "Recommendname",
            "Recommendflags",
            "Recommendversion",
            "Recommends",
        )?,
        suggests: parse_relations(
            object,
            "Suggestname",
            "Suggestflags",
            "Suggestversion",
            "Suggests",
        )?,
    })
}

/// Lists per-file attributes that live only in the RPM header, plus normalized
/// `%config` file paths that can be preserved across formats.
fn unpreserved_file_metadata(
    object: &serde_json::Map<String, Value>,
) -> Result<(Vec<String>, Vec<String>)> {
    const CONFIG: u32 = 1 << 0;
    const GHOST: u32 = 1 << 6;

    let dirs = string_list(object, "Dirnames");
    let indexes = u32_list(object, "Dirindexes")?;
    let flags = u32_list(object, "Fileflags")?;
    let modes = u32_list(object, "Filemodes")?;
    let users = string_list(object, "Fileusername");
    let groups = string_list(object, "Filegroupname");
    // Not `string_list`: most entries are empty and positions must stay aligned.
    let caps = string_list(object, "Filecaps");

    let mut notes = Vec::new();
    let mut config_files = Vec::new();
    for (i, base) in string_list(object, "Basenames").iter().enumerate() {
        let dir = indexes
            .get(i)
            .and_then(|&d| dirs.get(d as usize))
            .map_or("", String::as_str);
        let path = format!("{dir}{base}");
        let flag = flags.get(i).copied().unwrap_or(0);
        if flag & GHOST != 0 {
            notes.push(format!("{path}: %ghost file (not part of the payload)"));
            continue;
        }
        if flag & CONFIG != 0 {
            let rel = path.trim_start_matches('/').trim_start_matches("./");
            if !rel.is_empty() {
                config_files.push(rel.to_string());
            }
        }
        let user = users.get(i).map_or("root", String::as_str);
        let group = groups.get(i).map_or("root", String::as_str);
        let mode = modes.get(i).copied().unwrap_or(0);
        // Outputs may assign these files to root, which would turn a
        // setuid-daemon program into a setuid-root one.
        if (mode & 0o4000 != 0 && user != "root") || (mode & 0o2000 != 0 && group != "root") {
            bail!("{path} is setuid/setgid for non-root {user}:{group}; refusing to convert");
        }
        if user != "root" || group != "root" {
            notes.push(format!(
                "{path}: ownership {user}:{group} (names are not carried over; check the result)"
            ));
        }
        if let Some(cap) = caps.get(i).filter(|c| !c.is_empty()) {
            notes.push(format!("{path}: file capability {cap}"));
        }
    }
    Ok((notes, config_files))
}

/// Unsupported RPM scriptlet/trigger tags (normalized to lowercase ASCII
/// letters/digits). Standard `%pre`/`%post`/`%preun`/`%postun` are extracted.
const UNSUPPORTED_SCRIPT_TAGS: &[&str] = &[
    "pretrans",
    "posttrans",
    "preuntrans",
    "postuntrans",
    "verifyscript",
    "triggerscripts",
    "filetriggerscripts",
    "transfiletriggerscripts",
    "pretransprog",
    "posttransprog",
    "preuntransprog",
    "postuntransprog",
    "verifyscriptprog",
    "triggerscriptprog",
    "filetriggerscriptprog",
    "transfiletriggerscriptprog",
];

/// Rejects RPM packages that contain unsupported advanced scriptlet/trigger tags.
fn reject_unsupported_scriptlets(object: &serde_json::Map<String, Value>) -> Result<()> {
    let mut found: Vec<String> = Vec::new();
    for (key, value) in object {
        let normalized: String = key
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_lowercase())
            .collect();
        if UNSUPPORTED_SCRIPT_TAGS.contains(&normalized.as_str()) && !json_value_is_empty(value) {
            found.push(key.clone());
        }
    }
    if !found.is_empty() {
        found.sort();
        bail!(
            "RPM package contains unsupported lifecycle scriptlet/trigger tag(s): {}. \
             Only standard %pre/%post/%preun/%postun scriptlets are supported",
            found.join(", ")
        );
    }
    Ok(())
}

/// Returns true when a JSON value is null, an empty string, or an empty array.
fn json_value_is_empty(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(text) => text.is_empty(),
        Value::Array(items) => items.is_empty(),
        _ => false,
    }
}

/// Extracts a required non-empty string tag.
fn required_string(object: &serde_json::Map<String, Value>, key: &str) -> Result<String> {
    match optional_string(object, key) {
        Some(value) => Ok(value),
        None => bail!("RPM metadata is missing required `{key}` tag"),
    }
}

/// Extracts an optional string tag, accepting either a scalar or a one-element
/// array (rpm's JSON output uses both shapes depending on tag cardinality).
fn optional_string(object: &serde_json::Map<String, Value>, key: &str) -> Option<String> {
    let value = object.get(key)?;
    let text = match value {
        Value::String(text) => text.clone(),
        Value::Array(items) => items.first()?.as_str()?.to_string(),
        _ => return None,
    };
    if text.is_empty() || text == "(none)" {
        None
    } else {
        Some(text)
    }
}

/// Extracts an optional `u32` tag (number or numeric string).
fn optional_u32(object: &serde_json::Map<String, Value>, key: &str) -> Result<Option<u32>> {
    let Some(value) = object.get(key) else {
        return Ok(None);
    };
    let value = match value {
        Value::Array(items) => match items.first() {
            Some(first) => first,
            None => return Ok(None),
        },
        other => other,
    };
    match value {
        Value::Null => Ok(None),
        Value::Number(number) => {
            let value = number
                .as_u64()
                .with_context(|| format!("RPM `{key}` is not a non-negative integer"))?;
            let value = u32::try_from(value)
                .with_context(|| format!("RPM `{key}` value {value} is out of range"))?;
            Ok(Some(value))
        }
        Value::String(text) if text.is_empty() => Ok(None),
        Value::String(text) => {
            let value: u32 = text
                .parse()
                .with_context(|| format!("RPM `{key}` value {text:?} is not an integer"))?;
            Ok(Some(value))
        }
        _ => bail!("RPM `{key}` has an unexpected JSON type"),
    }
}

/// Reads one aligned RPM relation array (names + flags + versions).
fn parse_relations(
    object: &serde_json::Map<String, Value>,
    name_key: &str,
    flags_key: &str,
    version_key: &str,
    label: &str,
) -> Result<Vec<RpmRelation>> {
    let names = string_list(object, name_key);
    if names.is_empty() {
        return Ok(Vec::new());
    }
    let flags = u32_list(object, flags_key)
        .with_context(|| format!("invalid RPM `{label}` flags in `{flags_key}`"))?;
    let versions = string_list(object, version_key);

    if !flags.is_empty() && flags.len() != names.len() {
        bail!(
            "RPM `{label}` metadata is inconsistent: {} names but {} flags",
            names.len(),
            flags.len()
        );
    }
    if !versions.is_empty() && versions.len() != names.len() {
        bail!(
            "RPM `{label}` metadata is inconsistent: {} names but {} versions",
            names.len(),
            versions.len()
        );
    }

    let mut relations = Vec::with_capacity(names.len());
    for (index, name) in names.into_iter().enumerate() {
        if name.is_empty() {
            bail!("RPM `{label}` contains an empty capability name");
        }
        relations.push(RpmRelation {
            name,
            flags: flags.get(index).copied().unwrap_or(0),
            version: versions.get(index).cloned().unwrap_or_default(),
        });
    }
    Ok(relations)
}

/// Reads a tag that may be encoded as a scalar string or an array of strings.
fn string_list(object: &serde_json::Map<String, Value>, key: &str) -> Vec<String> {
    match object.get(key) {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::String(text)) => {
            if text.is_empty() {
                Vec::new()
            } else {
                vec![text.clone()]
            }
        }
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| item.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    }
}

/// Reads a numeric tag that may be encoded as a scalar or array of numbers.
fn u32_list(object: &serde_json::Map<String, Value>, key: &str) -> Result<Vec<u32>> {
    let Some(value) = object.get(key) else {
        return Ok(Vec::new());
    };
    let items: Vec<&Value> = match value {
        Value::Array(items) => items.iter().collect(),
        Value::Null => return Ok(Vec::new()),
        other => vec![other],
    };
    let mut result = Vec::with_capacity(items.len());
    for item in items {
        let number = match item {
            Value::Number(number) => number
                .as_u64()
                .and_then(|value| u32::try_from(value).ok())
                .context("number is not a u32")?,
            Value::String(text) => text.parse::<u32>().context("string is not a u32")?,
            _ => bail!("unexpected JSON value in `{key}`"),
        };
        result.push(number);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_JSON: &str = r#"{
        "Name": "hello",
        "Epoch": 1,
        "Version": "2.3.4",
        "Release": "5",
        "Arch": "x86_64",
        "Summary": "Greeting program",
        "Description": "Greeting program\nA small test package.",
        "Url": "https://example.com/hello",
        "Packager": "Ada <ada@example.com>",
        "License": "MIT",
        "Requirename": ["glibc", "rpmlib(FileDigests)"],
        "Requireflags": [12, 16777226],
        "Requireversion": ["2.34", "4.6.0-1"],
        "Providename": ["hello-virtual", "hello", "hello(x86-64)"],
        "Provideflags": [0, 8, 8],
        "Provideversion": ["", "1:2.3.4-5", "1:2.3.4-5"],
        "Conflictname": "old-hello",
        "Conflictflags": 0,
        "Conflictversion": ""
    }"#;

    #[test]
    fn parses_metadata_and_scalar_or_array_relations() {
        let metadata = parse_rpm_json(SAMPLE_JSON).unwrap();
        assert_eq!(metadata.name, "hello");
        assert_eq!(metadata.epoch, Some(1));
        assert_eq!(metadata.version, "2.3.4");
        assert_eq!(metadata.release, "5");
        assert_eq!(metadata.arch, "x86_64");
        assert_eq!(metadata.summary.as_deref(), Some("Greeting program"));
        assert_eq!(
            metadata.description.as_deref(),
            Some("Greeting program\nA small test package.")
        );
        assert_eq!(metadata.url.as_deref(), Some("https://example.com/hello"));
        assert_eq!(metadata.packager.as_deref(), Some("Ada <ada@example.com>"));
        assert_eq!(metadata.license.as_deref(), Some("MIT"));
        assert_eq!(metadata.requires.len(), 2);
        assert_eq!(metadata.requires[0].name, "glibc");
        assert_eq!(metadata.requires[0].flags, 12);
        assert_eq!(metadata.requires[0].version, "2.34");
        assert_eq!(metadata.provides.len(), 3);
        assert_eq!(metadata.conflicts.len(), 1);
        assert_eq!(metadata.conflicts[0].name, "old-hello");
    }

    #[test]
    fn accepts_missing_optional_fields_and_absent_epoch() {
        let json = r#"{
            "Name": "minimal", "Version": "1.0", "Release": "1",
            "Arch": "noarch", "Summary": "Minimal", "Description": "Minimal",
            "License": ""
        }"#;
        let metadata = parse_rpm_json(json).unwrap();
        assert_eq!(metadata.epoch, None);
        assert_eq!(metadata.license, None);
        assert_eq!(metadata.url, None);
        assert!(metadata.requires.is_empty());
        assert!(metadata.provides.is_empty());
    }

    #[test]
    fn reports_file_metadata_that_cannot_be_preserved() {
        let json = r#"{
            "Name": "own", "Version": "1", "Release": "1", "Arch": "noarch",
            "Dirnames": ["/etc/", "/usr/bin/"], "Dirindexes": [0, 1],
            "Basenames": ["own.conf", "own"], "Fileflags": [17, 0],
            "Fileusername": ["root", "daemon"], "Filegroupname": ["root", "daemon"],
            "Filecaps": ["", "cap_net_raw=ep"]
        }"#;
        let metadata = parse_rpm_json(json).unwrap();
        let notes = metadata.unpreserved.join("\n");
        assert_eq!(metadata.config_files, vec!["etc/own.conf"]);
        assert!(
            notes.contains("/usr/bin/own: ownership daemon:daemon"),
            "{notes}"
        );
        assert!(notes.contains("/usr/bin/own: file capability"), "{notes}");
    }

    #[test]
    fn rejects_non_root_setuid_files() {
        let json = r#"{
            "Name": "own", "Version": "1", "Release": "1", "Arch": "noarch",
            "Dirnames": "/usr/bin/", "Dirindexes": 0, "Basenames": "own",
            "Filemodes": 35309, "Fileusername": "daemon", "Filegroupname": "daemon"
        }"#;
        let err = parse_rpm_json(json).unwrap_err().to_string();
        assert!(err.contains("refusing"), "{err}");
    }

    #[test]
    fn rejects_missing_required_fields() {
        let json = r#"{"Version": "1.0", "Release": "1", "Arch": "x86_64"}"#;
        let err = parse_rpm_json(json).unwrap_err().to_string();
        assert!(err.contains("missing required `Name`"), "{err}");
    }

    #[test]
    fn extracts_standard_scriptlets_and_rejects_advanced_tags() {
        let json = r#"{
            "Name": "hello", "Version": "1.0", "Release": "1", "Arch": "x86_64",
            "Prein": "echo pre\n", "Postin": "echo post\n", "Postinprog": "/bin/bash",
            "Preun": "echo preun\n", "Postun": "echo postun\n"
        }"#;
        let metadata = parse_rpm_json(json).unwrap();
        assert_eq!(metadata.scripts.prein.as_deref(), Some("echo pre\n"));
        assert_eq!(metadata.scripts.postin.as_deref(), Some("echo post\n"));
        assert_eq!(metadata.scripts.postin_prog.as_deref(), Some("/bin/bash"));
        assert_eq!(metadata.scripts.preun.as_deref(), Some("echo preun\n"));
        assert_eq!(metadata.scripts.postun.as_deref(), Some("echo postun\n"));

        for (key, value) in [
            ("Posttrans", "echo trans\n"),
            ("TriggerScripts", "echo trigger\n"),
            ("VerifyScript", "echo verify\n"),
        ] {
            let json = format!(
                r#"{{
                    "Name": "hello", "Version": "1.0", "Release": "1",
                    "Arch": "x86_64", "{key}": {value:?}
                }}"#
            );
            let err = parse_rpm_json(&json).unwrap_err().to_string();
            assert!(err.contains("scriptlet"), "{key}: {err}");
            assert!(err.contains(key), "{key}: {err}");
        }
    }

    #[test]
    fn rejects_inconsistent_relation_arrays() {
        let json = r#"{
            "Name": "hello", "Version": "1.0", "Release": "1", "Arch": "x86_64",
            "Requirename": ["a", "b"], "Requireflags": [0]
        }"#;
        let err = parse_rpm_json(json).unwrap_err().to_string();
        assert!(err.contains("inconsistent"), "{err}");
    }
}

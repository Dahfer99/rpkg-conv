//! End-to-end tests for Milestone 3 RPM support and the remaining
//! cross-format conversions:
//! - RPM -> `.deb` and RPM -> Arch
//! - `.deb` -> RPM and Arch -> RPM
//! - scriptlet rejection and strict/lenient dependency policy for RPM input.
//!
//! Fixtures are built with nFPM (for `.rpm`), in-memory `ar`/`tar` (for
//! `.deb`), or in-memory zstd tar (for Arch). Outputs are inspected with
//! `dpkg-deb`, `pacman`/`bsdtar`, and `rpm`/`rpm2cpio`/`cpio`.

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use flate2::Compression;
use flate2::write::GzEncoder;

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

fn run_tool(tool: &str, args: &[&str]) -> String {
    let output = Command::new(tool)
        .args(args)
        .output()
        .unwrap_or_else(|err| panic!("failed to run {tool}: {err}"));
    assert!(
        output.status.success(),
        "{tool} failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn run_rpm(db: &Path, args: &[&str]) -> String {
    let output = Command::new("rpm")
        .arg("--dbpath")
        .arg(db)
        .args(args)
        .output()
        .unwrap_or_else(|err| panic!("failed to run rpm: {err}"));
    assert!(
        output.status.success(),
        "rpm failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn extract_rpm_payload(rpm_path: &Path, dest: &Path) {
    let output = Command::new("rpm2cpio")
        .arg(rpm_path)
        .output()
        .expect("failed to run rpm2cpio");
    assert!(
        output.status.success(),
        "rpm2cpio failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let cpio_bytes = output.stdout;

    let mut child = Command::new("cpio")
        .args(["-idmu", "--quiet"])
        .current_dir(dest)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to run cpio");
    child.stdin.take().unwrap().write_all(&cpio_bytes).unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(
        result.status.success(),
        "cpio failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
}

fn assert_rpm_payload(extract: &Path) {
    let hello = extract.join("usr/bin/hello");
    assert_eq!(fs::read(&hello).unwrap(), b"#!/bin/sh\necho hello\n");
    assert_eq!(
        fs::symlink_metadata(&hello).unwrap().permissions().mode() & 0o7777,
        0o755
    );

    let hi = extract.join("usr/bin/hi");
    assert_eq!(fs::read_link(&hi).unwrap(), Path::new("hello"));

    assert_eq!(
        fs::read(extract.join("usr/share/doc/hello/README")).unwrap(),
        b"Hello docs\n"
    );
    // Source metadata must not leak into the RPM payload.
    assert!(!extract.join(".PKGINFO").exists());
    assert!(!extract.join(".MTREE").exists());
}

/// Builds a scriptless RPM fixture with nFPM using Fedora-style dependencies.
fn build_rpm_fixture(tmp: &Path, file_stem: &str, depends: &[&str], scripted: bool) -> PathBuf {
    let root = tmp.join(format!("{file_stem}-root"));
    fs::create_dir_all(root.join("usr/bin")).unwrap();
    fs::create_dir_all(root.join("usr/share/doc/hello")).unwrap();
    fs::write(root.join("usr/bin/hello"), b"#!/bin/sh\necho hello\n").unwrap();
    fs::set_permissions(
        root.join("usr/bin/hello"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    fs::write(root.join("usr/share/doc/hello/README"), b"Hello docs\n").unwrap();

    let mut config = serde_json::json!({
        "name": "hello",
        "arch": "amd64",
        "platform": "linux",
        "version": "2.3.4",
        "release": "5",
        "epoch": "1",
        "version_schema": "none",
        "maintainer": "Ada Lovelace <ada@example.com>",
        "description": "Greeting program\nA small self-contained test package.",
        "homepage": "https://example.com/hello",
        "depends": depends,
        "recommends": ["zlib-ng-compat"],
        "suggests": ["python3"],
        "provides": ["hello-virtual=2.3.4"],
        "conflicts": ["old-hello"],
        "replaces": ["old-hello"],
        "disable_globbing": true,
        "contents": [
            {
                "src": root.join("usr/bin/hello").to_str().unwrap(),
                "dst": "/usr/bin/hello",
                "file_info": {
                    "mode": 0o755,
                    "owner": "root",
                    "group": "root",
                    "mtime": "2009-02-13T23:31:30Z"
                }
            },
            {
                "src": root.join("usr/share/doc/hello/README").to_str().unwrap(),
                "dst": "/usr/share/doc/hello/README",
                "file_info": {
                    "mode": 0o644,
                    "owner": "root",
                    "group": "root",
                    "mtime": "2009-02-13T23:31:30Z"
                }
            },
            {"src": "hello", "dst": "/usr/bin/hi", "type": "symlink"}
        ]
    });

    if scripted {
        let script = tmp.join("postinstall.sh");
        fs::write(&script, b"#!/bin/sh\necho installed\n").unwrap();
        config["scripts"] = serde_json::json!({
            "postinstall": script.to_str().unwrap()
        });
    }

    let config_path = tmp.join(format!("{file_stem}.nfpm.json"));
    fs::write(&config_path, serde_json::to_string_pretty(&config).unwrap()).unwrap();
    let rpm_path = tmp.join(format!("{file_stem}.rpm"));
    run_tool(
        "nfpm",
        &[
            "package",
            "--config",
            config_path.to_str().unwrap(),
            "--packager",
            "rpm",
            "--target",
            rpm_path.to_str().unwrap(),
        ],
    );
    rpm_path
}

// ---------------------------------------------------------------------------
// `.deb` fixture helpers
// ---------------------------------------------------------------------------

const SAMPLE_CONTROL: &str = "\
Package: hello
Version: 1:2.3.4-5
Architecture: amd64
Maintainer: Ada Lovelace <ada@example.com>
Homepage: https://example.com/hello
Section: utils
Priority: optional
Depends: libc6 (>= 2.34), zlib1g
Recommends: libgtk-3-0
Suggests: liblzma5
Provides: hello-virtual
Conflicts: old-hello
Replaces: old-hello
Description: Greeting program
 A small self-contained test package.
";

fn append_ar_member(builder: &mut ar::Builder<Vec<u8>>, name: &str, data: &[u8]) {
    let header = ar::Header::new(name.as_bytes().to_vec(), data.len() as u64);
    builder.append(&header, data).unwrap();
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn append_tar_file(builder: &mut tar::Builder<Vec<u8>>, path: &str, data: &[u8], mode: u32) {
    let mut header = tar::Header::new_gnu();
    header.set_size(data.len() as u64);
    header.set_mode(mode);
    header.set_mtime(1_234_567_890);
    header.set_entry_type(tar::EntryType::Regular);
    header.set_uid(0);
    header.set_gid(0);
    header.set_username("root").unwrap();
    header.set_groupname("root").unwrap();
    header.set_cksum();
    builder.append_data(&mut header, path, data).unwrap();
}

fn append_tar_dir(builder: &mut tar::Builder<Vec<u8>>, path: &str, mode: u32) {
    let mut header = tar::Header::new_gnu();
    header.set_size(0);
    header.set_mode(mode);
    header.set_mtime(1_234_567_890);
    header.set_entry_type(tar::EntryType::Directory);
    header.set_uid(0);
    header.set_gid(0);
    header.set_username("root").unwrap();
    header.set_groupname("root").unwrap();
    header.set_cksum();
    builder
        .append_data(&mut header, path, std::io::empty())
        .unwrap();
}

fn append_tar_symlink(builder: &mut tar::Builder<Vec<u8>>, path: &str, target: &str) {
    let mut header = tar::Header::new_gnu();
    header.set_size(0);
    header.set_mode(0o777);
    header.set_mtime(1_234_567_890);
    header.set_entry_type(tar::EntryType::Symlink);
    header.set_uid(0);
    header.set_gid(0);
    header.set_username("root").unwrap();
    header.set_groupname("root").unwrap();
    header.set_link_name(target).unwrap();
    header.set_cksum();
    builder
        .append_data(&mut header, path, std::io::empty())
        .unwrap();
}

fn build_data_tar() -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    append_tar_dir(&mut builder, "usr/share/doc/hello", 0o755);
    append_tar_file(
        &mut builder,
        "./usr/bin/hello",
        b"#!/bin/sh\necho hello\n",
        0o755,
    );
    append_tar_file(
        &mut builder,
        "usr/share/doc/hello/README",
        b"Hello docs\n",
        0o644,
    );
    append_tar_symlink(&mut builder, "usr/bin/hi", "hello");
    builder.into_inner().unwrap()
}

fn build_deb(control_text: &str, scripts: &[(&str, &[u8])]) -> Vec<u8> {
    let control_tar = {
        let mut builder = tar::Builder::new(Vec::new());
        append_tar_file(&mut builder, "control", control_text.as_bytes(), 0o644);
        for (name, body) in scripts {
            append_tar_file(&mut builder, name, body, 0o755);
        }
        builder.into_inner().unwrap()
    };

    let mut ar_builder = ar::Builder::new(Vec::new());
    append_ar_member(&mut ar_builder, "debian-binary", b"2.0\n");
    append_ar_member(&mut ar_builder, "control.tar.gz", &gzip(&control_tar));
    append_ar_member(&mut ar_builder, "data.tar.gz", &gzip(&build_data_tar()));
    ar_builder.into_inner().unwrap()
}

// ---------------------------------------------------------------------------
// Arch fixture helpers
// ---------------------------------------------------------------------------

const SAMPLE_PKGINFO: &str = "\
pkgname = hello
pkgbase = hello
pkgver = 1:2.3.4-5
pkgdesc = Greeting program
url = https://example.com/hello
packager = Ada Lovelace <ada@example.com>
arch = x86_64
license = MIT
depend = glibc>=2.34
depend = zlib
provides = hello-virtual=2.3.4
conflict = old-hello
replaces = old-hello
optdepend = python: for scripting
makedepend = rust
";

fn build_arch_package(pkginfo: &str) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    append_tar_file(&mut builder, ".PKGINFO", pkginfo.as_bytes(), 0o644);
    append_tar_file(&mut builder, ".MTREE", b"mtree metadata", 0o644);
    append_tar_dir(&mut builder, "usr/share/doc/hello", 0o755);
    append_tar_file(
        &mut builder,
        "usr/bin/hello",
        b"#!/bin/sh\necho hello\n",
        0o755,
    );
    append_tar_file(
        &mut builder,
        "usr/share/doc/hello/README",
        b"Hello docs\n",
        0o644,
    );
    append_tar_symlink(&mut builder, "usr/bin/hi", "hello");
    let tar = builder.into_inner().unwrap();
    zstd::stream::encode_all(tar.as_slice(), 3).unwrap()
}

// ---------------------------------------------------------------------------
// RPM -> other formats
// ---------------------------------------------------------------------------

#[test]
fn converts_rpm_to_deb_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let rpm_path = build_rpm_fixture(
        tmp.path(),
        "fixture",
        &["glibc>=2.34", "zlib-ng-compat"],
        false,
    );
    let out_path = tmp.path().join("hello_2.3.4-5_amd64.deb");
    let ir_path = tmp.path().join("ir.json");

    let output = Command::new(env!("CARGO_BIN_EXE_pkgconv"))
        .arg("convert")
        .arg(&rpm_path)
        .arg("-o")
        .arg(&out_path)
        .arg("--dump-ir")
        .arg(&ir_path)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "pkgconv failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );

    assert!(
        stdout.contains("Package: hello 1:2.3.4-5 (x86_64)"),
        "{stdout}"
    );
    assert!(stdout.contains("Files: 3"), "{stdout}");
    assert!(stdout.contains("glibc -> libc6"), "{stdout}");
    assert!(stdout.contains("zlib-ng-compat -> zlib1g"), "{stdout}");

    let ir: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&ir_path).unwrap()).unwrap();
    assert_eq!(ir["source_format"], "rpm");
    assert_eq!(ir["name"], "hello");
    assert_eq!(ir["architecture"], "x86_64");
    assert_eq!(ir["version"]["epoch"], 1);
    assert_eq!(ir["version"]["upstream"], "2.3.4");
    assert_eq!(ir["version"]["revision"], "5");
    assert!(ir["scripts"].as_array().unwrap().is_empty());
    assert_eq!(ir["files"].as_array().unwrap().len(), 3);
    assert_eq!(
        ir["relations"]["depends"][0]["alternatives"][0]["name"],
        "libc6"
    );
    assert_eq!(
        ir["relations"]["depends"][0]["alternatives"][0]["source_name"],
        "glibc"
    );
    assert_eq!(
        ir["relations"]["depends"][1]["alternatives"][0]["name"],
        "zlib1g"
    );
    assert_eq!(
        ir["relations"]["recommends"][0]["alternatives"][0]["name"],
        "zlib1g"
    );
    assert_eq!(
        ir["relations"]["suggests"][0]["alternatives"][0]["name"],
        "python3"
    );
    assert_eq!(
        ir["relations"]["provides"][0]["alternatives"][0]["name"],
        "hello-virtual"
    );
    assert_eq!(
        ir["relations"]["provides"][0]["alternatives"][0]["constraint"]["version"]["upstream"],
        "2.3.4"
    );
    assert_eq!(
        ir["relations"]["conflicts"][0]["alternatives"][0]["name"],
        "old-hello"
    );
    assert_eq!(
        ir["relations"]["replaces"][0]["alternatives"][0]["name"],
        "old-hello"
    );

    let info = run_tool("dpkg-deb", &["--info", out_path.to_str().unwrap()]);
    assert!(info.contains("Package: hello"), "{info}");
    assert!(info.contains("Version: 1:2.3.4-5"), "{info}");
    assert!(info.contains("Architecture: amd64"), "{info}");
    assert!(
        info.contains("Maintainer: Ada Lovelace <ada@example.com>"),
        "{info}"
    );
    assert!(info.contains("Depends: libc6 (>= 2.34), zlib1g"), "{info}");
    assert!(info.contains("Recommends: zlib1g"), "{info}");
    assert!(info.contains("Suggests: python3"), "{info}");
    assert!(info.contains("Conflicts: old-hello"), "{info}");
    assert!(info.contains("Provides: hello-virtual (= 2.3.4)"), "{info}");
    assert!(info.contains("Replaces: old-hello"), "{info}");
    assert!(
        info.contains("Homepage: https://example.com/hello"),
        "{info}"
    );
    assert!(info.contains("Description: Greeting program"), "{info}");
    assert!(
        info.contains("A small self-contained test package."),
        "{info}"
    );

    let contents = run_tool("dpkg-deb", &["--contents", out_path.to_str().unwrap()]);
    assert!(contents.contains("usr/bin/hello"), "{contents}");
    assert!(contents.contains("usr/bin/hi -> hello"), "{contents}");
    assert!(
        contents.contains("usr/share/doc/hello/README"),
        "{contents}"
    );

    let extracted = tmp.path().join("deb-extracted");
    fs::create_dir_all(&extracted).unwrap();
    run_tool(
        "dpkg-deb",
        &[
            "--extract",
            out_path.to_str().unwrap(),
            extracted.to_str().unwrap(),
        ],
    );
    assert_eq!(
        fs::read(extracted.join("usr/bin/hello")).unwrap(),
        b"#!/bin/sh\necho hello\n"
    );
    assert_eq!(
        fs::read_link(extracted.join("usr/bin/hi")).unwrap(),
        Path::new("hello")
    );
    assert_eq!(
        fs::read(extracted.join("usr/share/doc/hello/README")).unwrap(),
        b"Hello docs\n"
    );
}

#[test]
fn converts_rpm_to_arch_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let rpm_path = build_rpm_fixture(
        tmp.path(),
        "fixture",
        &["glibc>=2.34", "zlib-ng-compat"],
        false,
    );
    let out_path = tmp.path().join("hello-2.3.4-5-x86_64.pkg.tar.zst");

    let output = Command::new(env!("CARGO_BIN_EXE_pkgconv"))
        .arg("convert")
        .arg(&rpm_path)
        .arg("-o")
        .arg(&out_path)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "pkgconv failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );

    assert!(stdout.contains("glibc -> glibc"), "{stdout}");
    assert!(stdout.contains("zlib-ng-compat -> zlib"), "{stdout}");
    assert!(stdout.contains("Recommends: zlib-ng-compat"), "{stdout}");
    assert!(stdout.contains("Suggests: python3"), "{stdout}");

    let info = run_tool("pacman", &["-Qip", out_path.to_str().unwrap()]);
    assert!(info.contains("Name            : hello"), "{info}");
    assert!(info.contains("Version         : 1:2.3.4-5"), "{info}");
    assert!(info.contains("Architecture    : x86_64"), "{info}");
    assert!(
        info.contains("Depends On      : glibc>=2.34  zlib"),
        "{info}"
    );
    assert!(
        info.contains("Provides        : hello-virtual=2.3.4"),
        "{info}"
    );
    assert!(info.contains("Conflicts With  : old-hello"), "{info}");
    assert!(info.contains("Replaces        : old-hello"), "{info}");
    assert!(info.contains("Optional Deps   : None"), "{info}");

    let files = run_tool("pacman", &["-Qlp", out_path.to_str().unwrap()]);
    assert!(files.contains("hello /usr/bin/hello"), "{files}");
    assert!(files.contains("hello /usr/bin/hi"), "{files}");
    assert!(
        files.contains("hello /usr/share/doc/hello/README"),
        "{files}"
    );

    let listing = run_tool("bsdtar", &["-tvf", out_path.to_str().unwrap()]);
    assert!(listing.contains("usr/bin/hi -> hello"), "{listing}");
    assert!(listing.contains(".PKGINFO"), "{listing}");

    let content = Command::new("bsdtar")
        .args(["-xOf"])
        .arg(&out_path)
        .arg("usr/bin/hello")
        .output()
        .unwrap();
    assert!(content.status.success());
    assert_eq!(content.stdout, b"#!/bin/sh\necho hello\n");
}

#[test]
fn rpm_unmapped_hard_dependency_fails_unless_allowed() {
    let tmp = tempfile::tempdir().unwrap();
    let rpm_path = build_rpm_fixture(tmp.path(), "mystery", &["unknown-lib>=1.0"], false);
    let out_path = tmp.path().join("mystery.deb");

    let output = Command::new(env!("CARGO_BIN_EXE_pkgconv"))
        .arg("convert")
        .arg(&rpm_path)
        .arg("-o")
        .arg(&out_path)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "conversion should fail");
    assert!(stderr.contains("unmapped RPM package name"), "{stderr}");
    assert!(stderr.contains("unknown-lib"), "{stderr}");
    assert!(!out_path.exists());

    let output = Command::new(env!("CARGO_BIN_EXE_pkgconv"))
        .arg("convert")
        .arg(&rpm_path)
        .arg("-o")
        .arg(&out_path)
        .arg("--allow-unmapped")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "conversion with --allow-unmapped failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(stdout.contains("unknown-lib"), "{stdout}");
    assert!(stdout.contains("kept unchanged"), "{stdout}");

    let info = run_tool("dpkg-deb", &["--info", out_path.to_str().unwrap()]);
    assert!(info.contains("Depends: unknown-lib (>= 1.0)"), "{info}");
}

#[test]
fn converts_rpm_package_with_scriptlet_to_deb_and_arch() {
    let tmp = tempfile::tempdir().unwrap();
    let rpm_path = build_rpm_fixture(tmp.path(), "scripted", &["glibc>=2.34"], true);
    let deb_out = tmp.path().join("scripted.deb");
    let arch_out = tmp.path().join("scripted.pkg.tar.zst");

    // RPM -> .deb
    let output = Command::new(env!("CARGO_BIN_EXE_pkgconv"))
        .arg("convert")
        .arg(&rpm_path)
        .arg("-o")
        .arg(&deb_out)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "rpm -> deb failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let control_dir = tmp.path().join("deb-control");
    run_tool(
        "dpkg-deb",
        &[
            "--control",
            deb_out.to_str().unwrap(),
            control_dir.to_str().unwrap(),
        ],
    );
    let postinst = Command::new("/bin/sh")
        .arg(control_dir.join("postinst"))
        .arg("configure")
        .output()
        .unwrap();
    assert!(postinst.status.success());
    assert_eq!(
        String::from_utf8_lossy(&postinst.stdout).trim(),
        "installed"
    );

    // RPM -> Arch
    let output = Command::new(env!("CARGO_BIN_EXE_pkgconv"))
        .arg("convert")
        .arg(&rpm_path)
        .arg("-o")
        .arg(&arch_out)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "rpm -> arch failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let info = run_tool("pacman", &["-Qip", arch_out.to_str().unwrap()]);
    assert!(info.contains("Install Script  : Yes"), "{info}");
}

// ---------------------------------------------------------------------------
// `.deb` / Arch -> RPM
// ---------------------------------------------------------------------------

#[test]
fn converts_deb_to_rpm_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let deb_path = tmp.path().join("hello_2.3.4-5_amd64.deb");
    let out_path = tmp.path().join("hello-2.3.4-5.x86_64.rpm");
    let ir_path = tmp.path().join("ir.json");
    fs::write(&deb_path, build_deb(SAMPLE_CONTROL, &[])).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_pkgconv"))
        .arg("convert")
        .arg(&deb_path)
        .arg("-o")
        .arg(&out_path)
        .arg("--dump-ir")
        .arg(&ir_path)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "pkgconv failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );

    assert!(
        stdout.contains("Package: hello 1:2.3.4-5 (x86_64)"),
        "{stdout}"
    );
    assert!(stdout.contains("libc6 -> glibc"), "{stdout}");
    assert!(stdout.contains("zlib1g -> zlib-ng-compat"), "{stdout}");
    assert!(stdout.contains("Section: utils"), "{stdout}");
    assert!(stdout.contains("Priority: optional"), "{stdout}");

    let ir: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&ir_path).unwrap()).unwrap();
    assert_eq!(ir["source_format"], "deb");
    assert_eq!(
        ir["relations"]["depends"][1]["alternatives"][0]["name"],
        "zlib-ng-compat"
    );
    assert_eq!(
        ir["relations"]["recommends"][0]["alternatives"][0]["name"],
        "gtk3"
    );
    assert_eq!(
        ir["relations"]["suggests"][0]["alternatives"][0]["name"],
        "xz-libs"
    );

    let rpm_db = tmp.path().join("rpmdb");
    fs::create_dir_all(&rpm_db).unwrap();
    let qip = run_rpm(&rpm_db, &["-qip", out_path.to_str().unwrap()]);
    assert!(qip.contains("Name        : hello"), "{qip}");
    assert!(qip.contains("Epoch       : 1"), "{qip}");
    assert!(qip.contains("Version     : 2.3.4"), "{qip}");
    assert!(qip.contains("Release     : 5"), "{qip}");
    assert!(qip.contains("Architecture: x86_64"), "{qip}");
    assert!(
        qip.contains("Packager    : Ada Lovelace <ada@example.com>"),
        "{qip}"
    );
    assert!(
        qip.contains("URL         : https://example.com/hello"),
        "{qip}"
    );
    assert!(qip.contains("Summary     : Greeting program"), "{qip}");
    assert!(
        qip.contains("A small self-contained test package."),
        "{qip}"
    );

    let requires = run_rpm(&rpm_db, &["-qp", "--requires", out_path.to_str().unwrap()]);
    assert!(requires.contains("glibc >= 2.34"), "{requires}");
    assert!(requires.contains("zlib-ng-compat"), "{requires}");
    assert!(!requires.contains("libc6"), "{requires}");
    assert!(!requires.contains("zlib1g"), "{requires}");

    let recommends = run_rpm(
        &rpm_db,
        &["-qp", "--recommends", out_path.to_str().unwrap()],
    );
    assert_eq!(recommends.trim(), "gtk3");
    let suggests = run_rpm(&rpm_db, &["-qp", "--suggests", out_path.to_str().unwrap()]);
    assert_eq!(suggests.trim(), "xz-libs");
    let provides = run_rpm(&rpm_db, &["-qp", "--provides", out_path.to_str().unwrap()]);
    assert!(provides.contains("hello-virtual"), "{provides}");
    let conflicts = run_rpm(&rpm_db, &["-qp", "--conflicts", out_path.to_str().unwrap()]);
    assert!(conflicts.contains("old-hello"), "{conflicts}");
    let obsoletes = run_rpm(&rpm_db, &["-qp", "--obsoletes", out_path.to_str().unwrap()]);
    assert!(obsoletes.contains("old-hello"), "{obsoletes}");

    let files = run_rpm(&rpm_db, &["-qlp", out_path.to_str().unwrap()]);
    assert!(files.contains("/usr/bin/hello"), "{files}");
    assert!(files.contains("/usr/bin/hi"), "{files}");
    assert!(files.contains("/usr/share/doc/hello/README"), "{files}");

    let extracted = tmp.path().join("rpm-extracted");
    fs::create_dir_all(&extracted).unwrap();
    extract_rpm_payload(&out_path, &extracted);
    assert_rpm_payload(&extracted);
}

#[test]
fn converts_deb_with_maintainer_scripts_to_rpm() {
    let tmp = tempfile::tempdir().unwrap();
    let deb_path = tmp.path().join("scripted.deb");
    let out_path = tmp.path().join("scripted.rpm");
    fs::write(
        &deb_path,
        build_deb(
            SAMPLE_CONTROL,
            &[("postinst", b"#!/bin/sh\necho configured:$1\n")],
        ),
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_pkgconv"))
        .arg("convert")
        .arg(&deb_path)
        .arg("-o")
        .arg(&out_path)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "pkgconv failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(stdout.contains("RPM scriptlets"), "{stdout}");

    let rpm_db = tmp.path().join("rpmdb");
    fs::create_dir_all(&rpm_db).unwrap();
    let scripts = run_rpm(&rpm_db, &["-qp", "--scripts", out_path.to_str().unwrap()]);
    assert!(scripts.contains("postinstall scriptlet"), "{scripts}");
    assert!(scripts.contains("echo configured:$1"), "{scripts}");
}

#[test]
fn converts_arch_to_rpm_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let arch_path = tmp.path().join("hello-2.3.4-5-x86_64.pkg.tar.zst");
    let out_path = tmp.path().join("hello-2.3.4-5.x86_64.rpm");
    let ir_path = tmp.path().join("ir.json");
    fs::write(&arch_path, build_arch_package(SAMPLE_PKGINFO)).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_pkgconv"))
        .arg("convert")
        .arg(&arch_path)
        .arg("-o")
        .arg(&out_path)
        .arg("--dump-ir")
        .arg(&ir_path)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "pkgconv failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );

    assert!(stdout.contains("glibc -> glibc"), "{stdout}");
    assert!(stdout.contains("zlib -> zlib-ng-compat"), "{stdout}");
    assert!(stdout.contains("License: MIT"), "{stdout}");
    assert!(stdout.contains("makedepend: rust"), "{stdout}");

    let ir: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&ir_path).unwrap()).unwrap();
    assert_eq!(ir["source_format"], "arch");
    assert_eq!(
        ir["relations"]["depends"][0]["alternatives"][0]["name"],
        "glibc"
    );
    assert_eq!(
        ir["relations"]["depends"][1]["alternatives"][0]["name"],
        "zlib-ng-compat"
    );
    assert_eq!(
        ir["relations"]["suggests"][0]["alternatives"][0]["name"],
        "python3"
    );

    let rpm_db = tmp.path().join("rpmdb");
    fs::create_dir_all(&rpm_db).unwrap();
    let qip = run_rpm(&rpm_db, &["-qip", out_path.to_str().unwrap()]);
    assert!(qip.contains("Name        : hello"), "{qip}");
    assert!(qip.contains("Epoch       : 1"), "{qip}");
    assert!(qip.contains("Version     : 2.3.4"), "{qip}");
    assert!(qip.contains("Release     : 5"), "{qip}");
    assert!(qip.contains("Architecture: x86_64"), "{qip}");
    assert!(qip.contains("Summary     : Greeting program"), "{qip}");

    let requires = run_rpm(&rpm_db, &["-qp", "--requires", out_path.to_str().unwrap()]);
    assert!(requires.contains("glibc >= 2.34"), "{requires}");
    assert!(requires.contains("zlib-ng-compat"), "{requires}");

    let suggests = run_rpm(&rpm_db, &["-qp", "--suggests", out_path.to_str().unwrap()]);
    assert_eq!(suggests.trim(), "python3");
    let provides = run_rpm(&rpm_db, &["-qp", "--provides", out_path.to_str().unwrap()]);
    assert!(provides.contains("hello-virtual = 2.3.4"), "{provides}");
    let conflicts = run_rpm(&rpm_db, &["-qp", "--conflicts", out_path.to_str().unwrap()]);
    assert!(conflicts.contains("old-hello"), "{conflicts}");
    let obsoletes = run_rpm(&rpm_db, &["-qp", "--obsoletes", out_path.to_str().unwrap()]);
    assert!(obsoletes.contains("old-hello"), "{obsoletes}");

    let extracted = tmp.path().join("rpm-extracted");
    fs::create_dir_all(&extracted).unwrap();
    extract_rpm_payload(&out_path, &extracted);
    assert_rpm_payload(&extracted);
}

#[test]
fn converts_rpm_soname_and_shell_deps_without_allow_unmapped() {
    let tmp = tempfile::tempdir().unwrap();
    let rpm_path = build_rpm_fixture(
        tmp.path(),
        "sonames",
        &[
            "libc.so.6()(64bit)",
            "libc.so.6(GLIBC_2.34)(64bit)",
            "libz.so.1()(64bit)",
            "/bin/sh",
        ],
        false,
    );
    let deb_out = tmp.path().join("sonames.deb");

    let output = Command::new(env!("CARGO_BIN_EXE_pkgconv"))
        .arg("convert")
        .arg(&rpm_path)
        .arg("-o")
        .arg(&deb_out)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "pkgconv failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(stdout.contains("GLIBC_2.34"), "{stdout}");

    let info = run_tool("dpkg-deb", &["--info", deb_out.to_str().unwrap()]);
    assert!(
        info.contains("Depends: libc6, zlib1g, dash"),
        "expected resolved runtime deps in deb control:\n{info}"
    );
}

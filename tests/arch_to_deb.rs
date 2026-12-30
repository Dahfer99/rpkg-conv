//! End-to-end tests for the Milestone 2 Arch -> `.deb` conversion.
//!
//! Each test builds a minimal Arch package in memory, writes it to a temp dir,
//! runs the compiled `pkgconv` binary, and inspects the produced `.deb` with
//! `dpkg-deb`/`dpkg` (so dpkg must be installed).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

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

fn build_arch_package(pkginfo: &str) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    append_tar_file(&mut builder, ".PKGINFO", pkginfo.as_bytes(), 0o644);
    // Metadata that the converter must skip from the payload.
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

fn assert_extracted_payload(extracted: &Path) {
    let hello = extracted.join("usr/bin/hello");
    assert_eq!(fs::read(&hello).unwrap(), b"#!/bin/sh\necho hello\n");
    assert_eq!(
        fs::symlink_metadata(&hello).unwrap().permissions().mode() & 0o7777,
        0o755
    );

    let hi = extracted.join("usr/bin/hi");
    assert_eq!(fs::read_link(&hi).unwrap(), Path::new("hello"));

    assert_eq!(
        fs::read(extracted.join("usr/share/doc/hello/README")).unwrap(),
        b"Hello docs\n"
    );
    // Arch metadata must not leak into the .deb payload.
    assert!(!extracted.join(".PKGINFO").exists());
    assert!(!extracted.join(".MTREE").exists());
}

#[test]
fn converts_arch_to_deb_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let arch_path = tmp.path().join("hello-2.3.4-5-x86_64.pkg.tar.zst");
    let out_path = tmp.path().join("hello_2.3.4-5_amd64.deb");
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

    assert!(
        stdout.contains("Package: hello 1:2.3.4-5 (x86_64)"),
        "{stdout}"
    );
    assert!(stdout.contains("Files: 4"), "{stdout}");
    assert!(stdout.contains("glibc -> libc6"), "{stdout}");
    assert!(stdout.contains("zlib -> zlib1g"), "{stdout}");
    assert!(stdout.contains("License: MIT"), "{stdout}");
    assert!(stdout.contains("makedepend: rust"), "{stdout}");

    // IR JSON dump should hold the normalized Arch metadata.
    let ir: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&ir_path).unwrap()).unwrap();
    assert_eq!(ir["source_format"], "arch");
    assert_eq!(ir["name"], "hello");
    assert_eq!(ir["architecture"], "x86_64");
    assert_eq!(ir["version"]["epoch"], 1);
    assert_eq!(ir["version"]["upstream"], "2.3.4");
    assert_eq!(ir["version"]["revision"], "5");
    assert_eq!(ir["files"].as_array().unwrap().len(), 4);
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

    // Output package exists.
    let metadata = fs::metadata(&out_path).unwrap();
    assert!(metadata.is_file() && metadata.len() > 0);

    // Inspect control metadata with dpkg-deb and dpkg.
    let info = run_tool("dpkg-deb", &["--info", out_path.to_str().unwrap()]);
    assert!(info.contains("Package: hello"), "{info}");
    assert!(info.contains("Version: 1:2.3.4-5"), "{info}");
    assert!(info.contains("Architecture: amd64"), "{info}");
    assert!(
        info.contains("Maintainer: Ada Lovelace <ada@example.com>"),
        "{info}"
    );
    assert!(info.contains("Depends: libc6 (>= 2.34), zlib1g"), "{info}");
    assert!(info.contains("Suggests: python3"), "{info}");
    assert!(info.contains("Conflicts: old-hello"), "{info}");
    assert!(info.contains("Provides: hello-virtual (= 2.3.4)"), "{info}");
    assert!(info.contains("Replaces: old-hello"), "{info}");
    assert!(
        info.contains("Homepage: https://example.com/hello"),
        "{info}"
    );
    assert!(info.contains("Description: Greeting program"), "{info}");

    let dpkg_info = run_tool("dpkg", &["--info", out_path.to_str().unwrap()]);
    assert!(dpkg_info.contains("Package: hello"), "{dpkg_info}");
    assert!(
        dpkg_info.contains("Depends: libc6 (>= 2.34), zlib1g"),
        "{dpkg_info}"
    );

    // Inspect file list and verify the payload through dpkg extraction.
    let contents = run_tool("dpkg-deb", &["--contents", out_path.to_str().unwrap()]);
    assert!(contents.contains("usr/bin/hello"), "{contents}");
    assert!(contents.contains("usr/bin/hi -> hello"), "{contents}");
    assert!(
        contents.contains("usr/share/doc/hello/README"),
        "{contents}"
    );
    assert!(!contents.contains(".PKGINFO"), "{contents}");
    assert!(!contents.contains(".MTREE"), "{contents}");

    let extracted = tmp.path().join("extracted");
    fs::create_dir_all(&extracted).unwrap();
    run_tool(
        "dpkg-deb",
        &[
            "--extract",
            out_path.to_str().unwrap(),
            extracted.to_str().unwrap(),
        ],
    );
    assert_extracted_payload(&extracted);
}

#[test]
fn unmapped_arch_hard_dependency_fails_by_default_and_is_allowed_with_flag() {
    let tmp = tempfile::tempdir().unwrap();
    let arch_path = tmp.path().join("mystery.pkg.tar.zst");
    let out_path = tmp.path().join("mystery.deb");

    let pkginfo = SAMPLE_PKGINFO.replace("depend = zlib", "depend = libunknown>=1.0");
    fs::write(&arch_path, build_arch_package(&pkginfo)).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_pkgconv"))
        .arg("convert")
        .arg(&arch_path)
        .arg("-o")
        .arg(&out_path)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "conversion should fail");
    assert!(stderr.contains("unmapped Arch package name"), "{stderr}");
    assert!(stderr.contains("libunknown"), "{stderr}");
    assert!(!out_path.exists());

    let output = Command::new(env!("CARGO_BIN_EXE_pkgconv"))
        .arg("convert")
        .arg(&arch_path)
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
    assert!(stdout.contains("libunknown"), "{stdout}");
    assert!(stdout.contains("kept unchanged"), "{stdout}");

    let info = run_tool("dpkg-deb", &["--info", out_path.to_str().unwrap()]);
    assert!(
        info.contains("Depends: libc6 (>= 2.34), libunknown (>= 1.0)"),
        "{info}"
    );
}

#[test]
fn converts_arch_install_script_into_deb_maintainer_scripts() {
    let tmp = tempfile::tempdir().unwrap();
    let arch_path = tmp.path().join("scripted.pkg.tar.zst");
    let out_path = tmp.path().join("scripted.deb");
    let control_dir = tmp.path().join("control");

    let install = "\
pre_install() { echo pre_in:$1; exit 0; }
post_install() { echo post_in:$1; }
pre_upgrade() { echo pre_up:$1:$2; }
post_upgrade() { echo post_up:$1:$2; }
pre_remove() { echo pre_rm:$1; }
post_remove() { echo post_rm:$1; }
";

    let mut builder = tar::Builder::new(Vec::new());
    append_tar_file(&mut builder, ".PKGINFO", SAMPLE_PKGINFO.as_bytes(), 0o644);
    append_tar_file(&mut builder, ".INSTALL", install.as_bytes(), 0o644);
    append_tar_file(&mut builder, "usr/bin/hello", b"hi", 0o755);
    let tar = builder.into_inner().unwrap();
    fs::write(
        &arch_path,
        zstd::stream::encode_all(tar.as_slice(), 3).unwrap(),
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_pkgconv"))
        .arg("convert")
        .arg(&arch_path)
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
    assert!(stdout.contains(".INSTALL"), "{stdout}");

    run_tool(
        "dpkg-deb",
        &[
            "--control",
            out_path.to_str().unwrap(),
            control_dir.to_str().unwrap(),
        ],
    );

    let run_script = |name: &str, args: &[&str]| -> String {
        let out = Command::new("/bin/sh")
            .arg(control_dir.join(name))
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{name} {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    assert_eq!(run_script("preinst", &["install"]), "pre_in:1:2.3.4-5");
    assert_eq!(
        run_script("preinst", &["upgrade", "1:2.0.0-1", "1:2.3.4-5"]),
        "pre_up:1:2.3.4-5:1:2.0.0-1"
    );
    assert_eq!(run_script("postinst", &["configure"]), "post_in:1:2.3.4-5");
    assert_eq!(
        run_script("postinst", &["configure", "1:2.0.0-1"]),
        "post_up:1:2.3.4-5:1:2.0.0-1"
    );
    assert_eq!(run_script("prerm", &["remove"]), "pre_rm:1:2.3.4-5");
    assert_eq!(run_script("postrm", &["remove"]), "post_rm:1:2.3.4-5");
}

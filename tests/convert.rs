//! End-to-end tests for the Milestone 1 `.deb` -> Arch conversion.
//!
//! Each test builds a minimal `.deb` in memory, writes it to a temp dir, runs
//! the compiled `pkgconv` binary, and inspects the resulting Arch package with
//! `pacman`/`bsdtar` (so nFPM, pacman and bsdtar must be installed).

use std::fs;
use std::io::Write;
use std::process::Command;

use flate2::Compression;
use flate2::write::GzEncoder;

const SAMPLE_CONTROL: &str = "\
Package: hello
Version: 1:2.3.4-5
Architecture: amd64
Maintainer: Ada Lovelace <ada@example.com>
Homepage: https://example.com/hello
Section: utils
Priority: optional
Depends: libc6 (>= 2.34)
Recommends: libgtk-3-0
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

fn build_deb(control_text: &str, data_tar: &[u8]) -> Vec<u8> {
    build_deb_with_scripts(control_text, data_tar, &[])
}

fn build_deb_with_scripts(
    control_text: &str,
    data_tar: &[u8],
    scripts: &[(&str, &[u8])],
) -> Vec<u8> {
    let control_tar = {
        let mut builder = tar::Builder::new(Vec::new());
        append_tar_file(&mut builder, "control", control_text.as_bytes(), 0o644);
        // Extra metadata that the converter should ignore (and not crash on).
        append_tar_file(&mut builder, "md5sums", b"deadbeef  usr/bin/hello\n", 0o644);
        for (name, body) in scripts {
            append_tar_file(&mut builder, name, body, 0o755);
        }
        builder.into_inner().unwrap()
    };

    let mut ar_builder = ar::Builder::new(Vec::new());
    append_ar_member(&mut ar_builder, "debian-binary", b"2.0\n");
    append_ar_member(&mut ar_builder, "control.tar.gz", &gzip(&control_tar));
    append_ar_member(&mut ar_builder, "data.tar.gz", &gzip(data_tar));
    ar_builder.into_inner().unwrap()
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

#[test]
fn converts_deb_to_arch_package_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let deb_path = tmp.path().join("hello_2.3.4-5_amd64.deb");
    let out_path = tmp.path().join("hello-2.3.4-5-x86_64.pkg.tar.zst");
    let ir_path = tmp.path().join("ir.json");

    fs::write(&deb_path, build_deb(SAMPLE_CONTROL, &build_data_tar())).unwrap();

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

    // Human-readable report: mapping, dropped weak dependency, file count.
    assert!(
        stdout.contains("Package: hello 1:2.3.4-5 (x86_64)"),
        "{stdout}"
    );
    assert!(stdout.contains("Files: 4"), "{stdout}");
    assert!(stdout.contains("libc6 -> glibc"), "{stdout}");
    assert!(stdout.contains("Recommends: libgtk-3-0"), "{stdout}");

    // IR JSON dump should exist and contain normalized data.
    let ir: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&ir_path).unwrap()).unwrap();
    assert_eq!(ir["source_format"], "deb");
    assert_eq!(ir["name"], "hello");
    assert_eq!(ir["architecture"], "x86_64");
    assert_eq!(ir["version"]["epoch"], 1);
    assert_eq!(ir["version"]["upstream"], "2.3.4");
    assert_eq!(ir["version"]["revision"], "5");
    assert_eq!(ir["files"].as_array().unwrap().len(), 4);
    assert_eq!(
        ir["relations"]["depends"][0]["alternatives"][0]["name"],
        "glibc"
    );
    assert_eq!(
        ir["relations"]["depends"][0]["alternatives"][0]["source_name"],
        "libc6"
    );

    // Output package exists.
    let metadata = fs::metadata(&out_path).unwrap();
    assert!(metadata.is_file() && metadata.len() > 0);

    // Inspect metadata with pacman.
    let info = run_tool("pacman", &["-Qip", out_path.to_str().unwrap()]);
    assert!(info.contains("Name            : hello"), "{info}");
    assert!(info.contains("Version         : 1:2.3.4-5"), "{info}");
    assert!(info.contains("Architecture    : x86_64"), "{info}");
    assert!(info.contains("Depends On      : glibc>=2.34"), "{info}");
    assert!(info.contains("Provides        : hello-virtual"), "{info}");
    assert!(info.contains("Conflicts With  : old-hello"), "{info}");
    assert!(info.contains("Replaces        : old-hello"), "{info}");
    assert!(info.contains("Optional Deps   : None"), "{info}");

    // Inspect file list with pacman.
    let files = run_tool("pacman", &["-Qlp", out_path.to_str().unwrap()]);
    assert!(files.contains("hello /usr/bin/hello"), "{files}");
    assert!(files.contains("hello /usr/bin/hi"), "{files}");
    assert!(
        files.contains("hello /usr/share/doc/hello/README"),
        "{files}"
    );

    // Verify file contents and symlink target through the archive itself.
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
fn unmapped_hard_dependency_fails_by_default_and_is_allowed_with_flag() {
    let tmp = tempfile::tempdir().unwrap();
    let deb_path = tmp.path().join("mystery.deb");
    let out_path = tmp.path().join("mystery.pkg.tar.zst");

    let control =
        SAMPLE_CONTROL.replace("Depends: libc6 (>= 2.34)", "Depends: libunknown (>= 1.0)");
    fs::write(&deb_path, build_deb(&control, &build_data_tar())).unwrap();

    // Default: hard dependency that is not in the map => failure, no output.
    let output = Command::new(env!("CARGO_BIN_EXE_pkgconv"))
        .arg("convert")
        .arg(&deb_path)
        .arg("-o")
        .arg(&out_path)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "conversion should fail");
    assert!(stderr.contains("unmapped Debian package name"), "{stderr}");
    assert!(stderr.contains("libunknown"), "{stderr}");
    assert!(!out_path.exists());

    // With --allow-unmapped, original name is kept and a warning reported.
    let output = Command::new(env!("CARGO_BIN_EXE_pkgconv"))
        .arg("convert")
        .arg(&deb_path)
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

    let info = run_tool("pacman", &["-Qip", out_path.to_str().unwrap()]);
    assert!(info.contains("Depends On      : libunknown>=1.0"), "{info}");
}

#[test]
fn converts_maintainer_scripts_into_arch_install_script() {
    let tmp = tempfile::tempdir().unwrap();
    let deb_path = tmp.path().join("scripted.deb");
    let out_path = tmp.path().join("scripted.pkg.tar.zst");

    let preinst = b"#!/bin/sh\ncase \"$1\" in\n  install) echo \"preinst install\" ;;\n  upgrade) echo \"preinst upgrade old=$2\" ;;\nesac\n";
    let postinst = b"#!/bin/bash\ncase \"$1\" in\n  configure) echo \"postinst configure old=${2:-none}\" ;;\nesac\n";
    // `exit 0` must only leave the child shell, not abort pacman's script or
    // skip later hooks combined into the same function.
    let prerm = b"#!/bin/sh\necho \"prerm $1 $2\"\nexit 0\n";
    let postrm = b"#!/bin/sh\necho \"postrm $1 $2\"\n";
    fs::write(
        &deb_path,
        build_deb_with_scripts(
            SAMPLE_CONTROL,
            &build_data_tar(),
            &[
                ("preinst", preinst),
                ("postinst", postinst),
                ("prerm", prerm),
                ("postrm", postrm),
            ],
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
    assert!(
        stdout.contains("maintainer scripts were translated"),
        "{stdout}"
    );

    let info = run_tool("pacman", &["-Qip", out_path.to_str().unwrap()]);
    assert!(info.contains("Install Script  : Yes"), "{info}");

    let listing = run_tool("bsdtar", &["-tf", out_path.to_str().unwrap()]);
    assert!(listing.lines().any(|line| line == ".INSTALL"), "{listing}");

    // Extract `.INSTALL` and exercise the generated Arch lifecycle functions
    // to confirm Debian actions/arguments are passed correctly.
    let install = Command::new("bsdtar")
        .args(["-xOf"])
        .arg(&out_path)
        .arg(".INSTALL")
        .output()
        .unwrap();
    assert!(install.status.success());
    let install_path = tmp.path().join("INSTALL");
    fs::write(&install_path, &install.stdout).unwrap();

    let run_function = |call: &str| -> String {
        let script = format!(
            ". '{}'; {}",
            install_path.to_str().unwrap().replace('\'', "'\\''"),
            call
        );
        run_tool("bash", &["-c", &script])
    };

    assert_eq!(run_function("pre_install 1.0"), "preinst install\n");
    assert_eq!(
        run_function("post_install 1.0"),
        "postinst configure old=none\n"
    );
    assert_eq!(
        run_function("pre_upgrade 2.0 1.0"),
        "prerm upgrade 2.0\npreinst upgrade old=1.0\n"
    );
    assert_eq!(
        run_function("post_upgrade 2.0 1.0"),
        "postrm upgrade 2.0\npostinst configure old=1.0\n"
    );
    assert_eq!(run_function("pre_remove 1.0"), "prerm remove \n");
    assert_eq!(run_function("post_remove 1.0"), "postrm remove \n");
}

#[test]
fn rejects_debconf_config_script() {
    let tmp = tempfile::tempdir().unwrap();
    let deb_path = tmp.path().join("config-script.deb");
    let out_path = tmp.path().join("config-script.pkg.tar.zst");

    fs::write(
        &deb_path,
        build_deb_with_scripts(
            SAMPLE_CONTROL,
            &build_data_tar(),
            &[("config", b"#!/bin/sh\nexit 0\n")],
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
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "conversion should fail");
    assert!(stderr.contains("debconf `config`"), "{stderr}");
    assert!(stderr.contains("no Arch equivalent"), "{stderr}");
    assert!(!out_path.exists());
}

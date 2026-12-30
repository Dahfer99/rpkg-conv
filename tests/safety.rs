//! Regressions for conversions that used to produce unsafe or broken output.

use std::fs;
use std::os::unix::fs::{PermissionsExt, chown};
use std::path::Path;
use std::process::{Command, Output};

/// Builds a tiny `.deb`; `setup` can adjust the payload file before packing.
fn build_deb(dir: &Path, depends: &str, setup: impl FnOnce(&Path)) {
    let root = dir.join("root");
    fs::create_dir_all(root.join("DEBIAN")).unwrap();
    fs::create_dir_all(root.join("usr/bin")).unwrap();
    let file = root.join("usr/bin/demo");
    fs::write(&file, "x\n").unwrap();
    setup(&file);
    fs::write(
        root.join("DEBIAN/control"),
        format!(
            "Package: jq\nVersion: 1\nArchitecture: all\nMaintainer: a <a@b>\n\
             Depends: {depends}\nDescription: d\n"
        ),
    )
    .unwrap();
    let status = Command::new("dpkg-deb")
        .arg("--build")
        .arg(&root)
        .arg(dir.join("in.deb"))
        .output()
        .unwrap()
        .status;
    assert!(status.success());
}

fn convert(dir: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pkgconv"))
        .arg("convert")
        .arg(dir.join("in.deb"))
        .arg("-o")
        .arg(dir.join("out.pkg.tar.zst"))
        .output()
        .unwrap()
}

#[test]
fn refuses_a_package_that_would_depend_on_itself() {
    let dir = tempfile::tempdir().unwrap();
    build_deb(dir.path(), "libjq1", |_| {});
    let output = convert(dir.path());
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("depend on itself"));
}

#[test]
fn refuses_to_turn_a_non_root_setuid_file_into_setuid_root() {
    let dir = tempfile::tempdir().unwrap();
    let mut owned = false;
    build_deb(dir.path(), "libc6", |file| {
        // chown needs privileges; without them there is nothing to test.
        owned = chown(file, Some(1), Some(1)).is_ok();
        fs::set_permissions(file, fs::Permissions::from_mode(0o4755)).unwrap();
    });
    if !owned {
        return;
    }
    let output = convert(dir.path());
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("setuid"));
}

#[test]
fn deb_output_lists_parent_directories_missing_from_the_source() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    fs::create_dir_all(root.join("usr/share/demo")).unwrap();
    fs::write(root.join("usr/share/demo/v"), "1\n").unwrap();
    fs::write(
        root.join(".PKGINFO"),
        "pkgname = demo\npkgver = 1-1\narch = any\npkgdesc = d\n",
    )
    .unwrap();
    // Name only the files, so the archive has no directory entries.
    let input = dir.path().join("in.pkg.tar");
    let status = Command::new("bsdtar")
        .arg("-cf")
        .arg(&input)
        .arg("-C")
        .arg(&root)
        .args([".PKGINFO", "usr/share/demo/v"])
        .status()
        .unwrap();
    assert!(status.success());
    let output = dir.path().join("out.deb");
    let status = Command::new(env!("CARGO_BIN_EXE_pkgconv"))
        .arg("convert")
        .arg(&input)
        .arg("-o")
        .arg(&output)
        .status()
        .unwrap();
    assert!(status.success());
    let listing = Command::new("dpkg-deb")
        .arg("-c")
        .arg(&output)
        .output()
        .unwrap();
    let listing = String::from_utf8_lossy(&listing.stdout);
    assert!(listing.contains(" usr/share/demo/\n"), "{listing}");
}

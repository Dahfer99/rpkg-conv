//! Safe unpacking of a `.deb` payload tarball (`data.tar.*`) into a rootfs
//! directory, plus the file manifest used later by the IR.
//!
//! Safety rules implemented here (a package archive is untrusted input):
//! - reject absolute paths and any `..` path component;
//! - never write through a symlink (check every parent component);
//! - reject symlink targets that escape the package root;
//! - hard links must point at an earlier regular file inside the rootfs;
//! - refuse to unpack into a non-empty directory.
#![allow(dead_code)] // Wired into the conversion pipeline in upcoming steps.

use std::cmp::Reverse;
use std::fs::{self, File, FileTimes, OpenOptions};
use std::io::{self, ErrorKind};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

/// What kind of filesystem entry a manifest row describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    /// Regular file.
    File,
    /// Directory.
    Directory,
    /// Symbolic link.
    Symlink,
    /// Hard link to another file in the package.
    Hardlink,
}

impl EntryKind {
    /// Short label used in reports and (later) the JSON IR.
    pub fn as_str(self) -> &'static str {
        match self {
            EntryKind::File => "file",
            EntryKind::Directory => "dir",
            EntryKind::Symlink => "symlink",
            EntryKind::Hardlink => "hardlink",
        }
    }
}

/// One row of the package file manifest.
///
/// Paths are normalized relative paths without a leading `./` or `/`,
/// e.g. `usr/bin/hello`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestEntry {
    /// Normalized relative path inside the package.
    pub path: String,
    /// Entry type.
    pub kind: EntryKind,
    /// Unix permission bits (mode & 0o7777).
    pub mode: u32,
    /// Numeric owner id from the tar header.
    pub uid: u32,
    /// Numeric group id from the tar header.
    pub gid: u32,
    /// Owner user name from the tar header, if present.
    pub owner: Option<String>,
    /// Owner group name from the tar header, if present.
    pub group: Option<String>,
    /// Symlink target (kept as written) or normalized hard link target.
    pub link_target: Option<String>,
    /// File size in bytes from the tar header.
    pub size: u64,
    /// Modification time in seconds since the Unix epoch.
    pub mtime: u64,
}

/// Header metadata copied out before reading the entry's body.
struct EntryMeta {
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: u64,
    size: u64,
    owner: Option<String>,
    group: Option<String>,
}

/// Directory whose final permissions and mtime are applied after extraction,
/// so restrictive modes cannot block writing its children.
struct DeferredDir {
    abs_path: PathBuf,
    mode: u32,
    mtime: u64,
}

/// Unpacks an uncompressed `data.tar` into `rootfs` and returns its manifest.
///
/// `rootfs` must be empty (or not exist yet); it is created if needed.
/// Owner/group ids are recorded in the manifest but not applied to the files
/// on disk (changing ownership requires privileges).
pub fn unpack_data_tar(data_tar: &[u8], rootfs: &Path) -> Result<Vec<ManifestEntry>> {
    prepare_empty_rootfs(rootfs)?;

    let mut archive = tar::Archive::new(data_tar);
    let mut manifest: Vec<ManifestEntry> = Vec::new();
    let mut deferred_dirs: Vec<DeferredDir> = Vec::new();

    for entry_result in archive
        .entries()
        .context("failed to read entries of data tarball")?
    {
        let mut entry = entry_result.context("failed to read a data tarball entry")?;
        let entry_type = entry.header().entry_type();

        // `entry.path()` already resolves GNU long names / PAX path fields.
        let raw_path = entry
            .path()
            .context("data tarball entry has an invalid path")?
            .into_owned();
        let rel_path = sanitize_relative_path(&raw_path)
            .with_context(|| format!("unsafe path {:?} in data tarball", raw_path))?;

        // Archives often start with a `./` directory entry for the root itself.
        // It has no useful path and is skipped; every other entry needs a path.
        if rel_path.as_os_str().is_empty() {
            if entry_type.is_dir() {
                continue;
            }
            bail!(
                "data tarball contains a non-directory entry with an empty path: {:?}",
                raw_path
            );
        }

        // Copy all header metadata out in one scope so `entry` is free to be
        // borrowed mutably for reading file contents afterwards.
        let meta = {
            let header = entry.header();
            let mode = header.mode().context("invalid mode in tar header")? & 0o7777;
            let uid = u32::try_from(header.uid().context("invalid uid in tar header")?)
                .context("uid in tar header does not fit in u32")?;
            let gid = u32::try_from(header.gid().context("invalid gid in tar header")?)
                .context("gid in tar header does not fit in u32")?;
            let mtime = header.mtime().context("invalid mtime in tar header")?;
            let size = header.size().context("invalid size in tar header")?;
            let owner = header
                .username()
                .ok()
                .flatten()
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let group = header
                .groupname()
                .ok()
                .flatten()
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            EntryMeta {
                mode,
                uid,
                gid,
                mtime,
                size,
                owner,
                group,
            }
        };

        let rel_str = path_to_utf8(&rel_path)?;
        let abs_path = rootfs.join(&rel_path);

        if entry_type.is_file() {
            // ---- Regular file ----
            ensure_parent_dirs(rootfs, &rel_path)?;

            // `create_new` refuses to overwrite anything and never follows a
            // symlink at the final component (O_CREAT | O_EXCL).
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&abs_path)
                .with_context(|| format!("failed to create file `{rel_str}`"))?;
            io::copy(&mut entry, &mut file)
                .with_context(|| format!("failed to write contents of `{rel_str}`"))?;

            // Preserve mtime, then apply the exact permission bits.
            file.set_times(FileTimes::new().set_modified(unix_time(meta.mtime)))
                .with_context(|| format!("failed to set mtime of `{rel_str}`"))?;
            fs::set_permissions(&abs_path, fs::Permissions::from_mode(meta.mode))
                .with_context(|| format!("failed to set permissions of `{rel_str}`"))?;

            manifest.push(make_manifest_entry(rel_str, EntryKind::File, &meta, None));
        } else if entry_type.is_dir() {
            // ---- Directory ----
            create_dir_entry(rootfs, &rel_path)?;

            // Apply final mode/mtime after all entries are unpacked.
            deferred_dirs.push(DeferredDir {
                abs_path: abs_path.clone(),
                mode: meta.mode,
                mtime: meta.mtime,
            });
            manifest.push(make_manifest_entry(
                rel_str,
                EntryKind::Directory,
                &meta,
                None,
            ));
        } else if entry_type.is_symlink() {
            // ---- Symbolic link ----
            let target = entry
                .link_name()
                .context("invalid symlink target in tar header")?
                .context("symlink entry has no link target")?
                .into_owned();
            if target.as_os_str().is_empty() {
                bail!("symlink `{rel_str}` has an empty target");
            }
            let target_str = target
                .to_str()
                .with_context(|| format!("symlink `{rel_str}` has a non-UTF-8 target"))?
                .to_string();

            // Lexically resolve the target: it must not climb above the root.
            validate_symlink_target(&rel_path, &target)
                .with_context(|| format!("unsafe symlink `{rel_str}` -> `{target_str}`"))?;

            ensure_parent_dirs(rootfs, &rel_path)?;
            symlink(&target, &abs_path)
                .with_context(|| format!("failed to create symlink `{rel_str}`"))?;

            manifest.push(make_manifest_entry(
                rel_str,
                EntryKind::Symlink,
                &meta,
                Some(target_str),
            ));
        } else if entry_type.is_hard_link() {
            // ---- Hard link ----
            let target = entry
                .link_name()
                .context("invalid hard link target in tar header")?
                .context("hard link entry has no link target")?
                .into_owned();
            // Hard link targets are archive-root-relative paths; apply the
            // same strict path rules as regular entries.
            let target_rel = sanitize_relative_path(&target)
                .with_context(|| format!("unsafe hard link target {:?} for `{rel_str}`", target))?;
            if target_rel.as_os_str().is_empty() {
                bail!("hard link `{rel_str}` has an empty target");
            }
            let target_str = path_to_utf8(&target_rel)?;

            // Target must already exist as a real regular file inside rootfs.
            let target_abs = verify_existing_regular_file(rootfs, &target_rel)
                .with_context(|| format!("unsafe hard link `{rel_str}` -> `{target_str}`"))?;

            ensure_parent_dirs(rootfs, &rel_path)?;
            fs::hard_link(&target_abs, &abs_path)
                .with_context(|| format!("failed to create hard link `{rel_str}`"))?;

            manifest.push(make_manifest_entry(
                rel_str,
                EntryKind::Hardlink,
                &meta,
                Some(target_str),
            ));
        } else {
            // FIFOs, device nodes, etc. are out of scope for Milestone 1.
            bail!("unsupported tar entry type {entry_type:?} for `{rel_str}`");
        }
    }

    apply_deferred_dir_metadata(&mut deferred_dirs)?;
    Ok(manifest)
}

/// Creates `rootfs` if missing and requires it to be an empty real directory.
fn prepare_empty_rootfs(rootfs: &Path) -> Result<()> {
    match fs::symlink_metadata(rootfs) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!("rootfs `{}` must not be a symlink", rootfs.display());
            }
            if !meta.is_dir() {
                bail!(
                    "rootfs `{}` exists but is not a directory",
                    rootfs.display()
                );
            }
            let mut entries = fs::read_dir(rootfs)
                .with_context(|| format!("failed to read rootfs `{}`", rootfs.display()))?;
            if entries.next().is_some() {
                bail!("rootfs `{}` must be empty", rootfs.display());
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(rootfs)
                .with_context(|| format!("failed to create rootfs `{}`", rootfs.display()))?;
        }
        Err(err) => {
            return Err(err)
                .with_context(|| format!("failed to inspect rootfs `{}`", rootfs.display()));
        }
    }
    Ok(())
}

/// Validates and normalizes a tar path into a relative path without `.` or `..`.
fn sanitize_relative_path(path: &Path) -> Result<PathBuf> {
    let mut clean = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {} // ignore leading/embedded `./`
            Component::ParentDir => {
                bail!("path contains `..` (path traversal): {}", path.display());
            }
            Component::RootDir | Component::Prefix(_) => {
                bail!("absolute path is not allowed: {}", path.display());
            }
        }
    }
    Ok(clean)
}

/// Ensures every parent component of `rel_path` exists as a real directory
/// inside `rootfs`, creating missing ones with mode 0o755.
fn ensure_parent_dirs(rootfs: &Path, rel_path: &Path) -> Result<()> {
    let Some(parent) = rel_path.parent() else {
        return Ok(());
    };

    let mut current = rootfs.to_path_buf();
    for component in parent.components() {
        let Component::Normal(part) = component else {
            // sanitize_relative_path guarantees only Normal components here.
            bail!(
                "unexpected path component in validated path `{}`",
                rel_path.display()
            );
        };
        current.push(part);

        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    bail!("refusing to write through symlink `{}`", current.display());
                }
                if !meta.is_dir() {
                    bail!(
                        "path component `{}` exists but is not a directory",
                        current.display()
                    );
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                fs::create_dir(&current).with_context(|| {
                    format!("failed to create directory `{}`", current.display())
                })?;
                // Use a predictable writable mode regardless of the user's umask.
                fs::set_permissions(&current, fs::Permissions::from_mode(0o755)).with_context(
                    || {
                        format!(
                            "failed to set permissions on directory `{}`",
                            current.display()
                        )
                    },
                )?;
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("failed to inspect path component `{}`", current.display())
                });
            }
        }
    }
    Ok(())
}

/// Creates the directory entry itself. Existing real directories are allowed
/// (implicit parent directories are common in tarballs); anything else is an
/// error.
fn create_dir_entry(rootfs: &Path, rel_path: &Path) -> Result<()> {
    ensure_parent_dirs(rootfs, rel_path)?;
    let abs_path = rootfs.join(rel_path);

    match fs::symlink_metadata(&abs_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!(
                    "directory `{}` conflicts with an existing symlink",
                    rel_path.display()
                );
            }
            if !meta.is_dir() {
                bail!(
                    "directory `{}` conflicts with an existing non-directory entry",
                    rel_path.display()
                );
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            fs::create_dir(&abs_path)
                .with_context(|| format!("failed to create directory `{}`", rel_path.display()))?;
            fs::set_permissions(&abs_path, fs::Permissions::from_mode(0o755)).with_context(
                || {
                    format!(
                        "failed to set permissions on directory `{}`",
                        rel_path.display()
                    )
                },
            )?;
        }
        Err(err) => {
            return Err(err).with_context(|| format!("failed to inspect `{}`", rel_path.display()));
        }
    }
    Ok(())
}

/// Checks that a symlink target stays inside the package root.
///
/// Relative targets are resolved from the link's parent directory; absolute
/// targets are resolved from the package root (`/`). In both cases climbing
/// above the root with `..` is rejected.
fn validate_symlink_target(link_rel: &Path, target: &Path) -> Result<()> {
    // Stack of normal path components representing the resolved location.
    let mut stack: Vec<std::ffi::OsString> = Vec::new();

    if !target.is_absolute() {
        // Start from the directory containing the symlink.
        if let Some(parent) = link_rel.parent() {
            for component in parent.components() {
                if let Component::Normal(part) = component {
                    stack.push(part.to_os_string());
                }
            }
        }
    }

    for component in target.components() {
        match component {
            Component::RootDir => stack.clear(), // absolute target starts at package root
            Component::CurDir => {}
            Component::Normal(part) => stack.push(part.to_os_string()),
            Component::ParentDir => {
                if stack.pop().is_none() {
                    bail!("symlink target escapes the package root");
                }
            }
            Component::Prefix(_) => bail!("unsupported symlink target prefix"),
        }
    }
    Ok(())
}

/// Resolves a hard link target, making sure it is an existing regular file
/// reached without traversing any symlink.
fn verify_existing_regular_file(rootfs: &Path, target_rel: &Path) -> Result<PathBuf> {
    let components: Vec<Component<'_>> = target_rel.components().collect();
    let Some((last, parents)) = components.split_last() else {
        bail!("hard link target path is empty");
    };

    let mut current = rootfs.to_path_buf();
    for component in parents {
        let Component::Normal(part) = component else {
            bail!("invalid hard link target path");
        };
        current.push(part);
        let meta = fs::symlink_metadata(&current).with_context(|| {
            format!(
                "hard link target directory `{}` is missing (target must appear earlier in the archive)",
                current.display()
            )
        })?;
        if meta.file_type().is_symlink() {
            bail!(
                "hard link target goes through symlink `{}`",
                current.display()
            );
        }
        if !meta.is_dir() {
            bail!(
                "hard link target component `{}` is not a directory",
                current.display()
            );
        }
    }

    let Component::Normal(last_part) = last else {
        bail!("invalid hard link target path");
    };
    current.push(last_part);

    let meta = fs::symlink_metadata(&current).with_context(|| {
        format!(
            "hard link target `{}` does not exist (target must appear earlier in the archive)",
            current.display()
        )
    })?;
    if meta.file_type().is_symlink() {
        bail!("hard link target `{}` is a symlink", current.display());
    }
    if !meta.is_file() {
        bail!(
            "hard link target `{}` is not a regular file",
            current.display()
        );
    }
    Ok(current)
}

/// Builds a manifest row from normalized path, kind, and copied header data.
fn make_manifest_entry(
    path: String,
    kind: EntryKind,
    meta: &EntryMeta,
    link_target: Option<String>,
) -> ManifestEntry {
    ManifestEntry {
        path,
        kind,
        mode: meta.mode,
        uid: meta.uid,
        gid: meta.gid,
        owner: meta.owner.clone(),
        group: meta.group.clone(),
        link_target,
        size: meta.size,
        mtime: meta.mtime,
    }
}

/// Applies final directory permissions and mtimes after extraction.
/// Deepest directories are processed first so that making a parent read-only
/// does not prevent opening its children.
fn apply_deferred_dir_metadata(dirs: &mut Vec<DeferredDir>) -> Result<()> {
    dirs.sort_by_key(|d| Reverse(d.abs_path.components().count()));

    for dir in dirs {
        // Opening a directory read-only is enough for futimens on Linux.
        let handle = File::open(&dir.abs_path)
            .with_context(|| format!("failed to open directory `{}`", dir.abs_path.display()))?;
        handle
            .set_times(FileTimes::new().set_modified(unix_time(dir.mtime)))
            .with_context(|| format!("failed to set mtime of `{}`", dir.abs_path.display()))?;
        fs::set_permissions(&dir.abs_path, fs::Permissions::from_mode(dir.mode)).with_context(
            || format!("failed to set permissions of `{}`", dir.abs_path.display()),
        )?;
    }
    Ok(())
}

/// Converts Unix seconds into a `SystemTime`.
fn unix_time(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

/// Converts a path to a UTF-8 string or returns a clear error.
fn path_to_utf8(path: &Path) -> Result<String> {
    path.to_str()
        .map(str::to_string)
        .with_context(|| format!("non-UTF-8 path is not supported: {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    /// Appends an entry with a raw header path so tests can also build
    /// malicious archives (absolute paths, `..`, symlink tricks, ...).
    fn append_raw(
        builder: &mut tar::Builder<Vec<u8>>,
        path: &str,
        entry_type: tar::EntryType,
        mode: u32,
        data: &[u8],
        link: Option<&str>,
    ) {
        let mut header = tar::Header::new_gnu();
        {
            let bytes = header.as_mut_bytes();
            let name = path.as_bytes();
            assert!(name.len() < 100, "test path too long for tar header");
            bytes[..name.len()].copy_from_slice(name);
            if let Some(link) = link {
                let link_bytes = link.as_bytes();
                assert!(link_bytes.len() < 100, "test link too long for tar header");
                bytes[157..157 + link_bytes.len()].copy_from_slice(link_bytes);
            }
        }
        header.set_size(data.len() as u64);
        header.set_mode(mode);
        header.set_uid(0);
        header.set_gid(0);
        header.set_username("root").unwrap();
        header.set_groupname("root").unwrap();
        header.set_mtime(1_234_567_890);
        header.set_entry_type(entry_type);
        header.set_cksum();
        builder.append(&header, data).unwrap();
    }

    fn finish(builder: tar::Builder<Vec<u8>>) -> Vec<u8> {
        builder.into_inner().unwrap()
    }

    fn empty_tar() -> Vec<u8> {
        finish(tar::Builder::new(Vec::new()))
    }

    #[test]
    fn unpacks_files_dirs_symlinks_and_hardlinks() {
        let mut builder = tar::Builder::new(Vec::new());

        // Explicit directory with a non-default mode.
        append_raw(
            &mut builder,
            "usr/share/doc/hello",
            tar::EntryType::Directory,
            0o750,
            b"",
            None,
        );
        // Regular file stored with a `./` prefix like real .deb payloads.
        append_raw(
            &mut builder,
            "./usr/bin/hello",
            tar::EntryType::Regular,
            0o755,
            b"hello\n",
            None,
        );
        // Relative symlink next to the file.
        append_raw(
            &mut builder,
            "usr/bin/hi",
            tar::EntryType::Symlink,
            0o777,
            b"",
            Some("hello"),
        );
        // Hard link pointing at the earlier regular file.
        append_raw(
            &mut builder,
            "usr/bin/hello-hard",
            tar::EntryType::Link,
            0o755,
            b"",
            Some("./usr/bin/hello"),
        );
        let tar_bytes = finish(builder);

        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path();
        let manifest = unpack_data_tar(&tar_bytes, rootfs).unwrap();

        assert_eq!(manifest.len(), 4);

        let get = |path: &str| manifest.iter().find(|e| e.path == path).unwrap();

        let file = get("usr/bin/hello");
        assert_eq!(file.kind, EntryKind::File);
        assert_eq!(file.mode, 0o755);
        assert_eq!(file.uid, 0);
        assert_eq!(file.gid, 0);
        assert_eq!(file.owner.as_deref(), Some("root"));
        assert_eq!(file.group.as_deref(), Some("root"));
        assert_eq!(file.link_target, None);
        assert_eq!(file.size, 6);
        assert_eq!(file.mtime, 1_234_567_890);

        let dir = get("usr/share/doc/hello");
        assert_eq!(dir.kind, EntryKind::Directory);
        assert_eq!(dir.mode, 0o750);

        let link = get("usr/bin/hi");
        assert_eq!(link.kind, EntryKind::Symlink);
        assert_eq!(link.link_target.as_deref(), Some("hello"));

        let hard = get("usr/bin/hello-hard");
        assert_eq!(hard.kind, EntryKind::Hardlink);
        assert_eq!(hard.link_target.as_deref(), Some("usr/bin/hello"));

        // Check what actually landed on disk.
        let hello_path = rootfs.join("usr/bin/hello");
        assert_eq!(fs::read(&hello_path).unwrap(), b"hello\n");
        assert_eq!(
            fs::symlink_metadata(&hello_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o755
        );
        assert_eq!(
            fs::symlink_metadata(&hello_path).unwrap().mtime(),
            1_234_567_890
        );

        let dir_meta = fs::symlink_metadata(rootfs.join("usr/share/doc/hello")).unwrap();
        assert_eq!(dir_meta.permissions().mode() & 0o7777, 0o750);
        assert_eq!(dir_meta.mtime(), 1_234_567_890);

        let hi_path = rootfs.join("usr/bin/hi");
        let hi_meta = fs::symlink_metadata(&hi_path).unwrap();
        assert!(hi_meta.file_type().is_symlink());
        assert_eq!(fs::read_link(&hi_path).unwrap(), Path::new("hello"));

        let hard_path = rootfs.join("usr/bin/hello-hard");
        assert_eq!(fs::read(&hard_path).unwrap(), b"hello\n");
        // Hard link shares the same inode as the original file.
        assert_eq!(
            fs::symlink_metadata(&hard_path).unwrap().ino(),
            fs::symlink_metadata(&hello_path).unwrap().ino()
        );
    }

    #[test]
    fn skips_root_directory_entry() {
        let mut builder = tar::Builder::new(Vec::new());
        append_raw(
            &mut builder,
            "./",
            tar::EntryType::Directory,
            0o755,
            b"",
            None,
        );
        append_raw(
            &mut builder,
            "./usr/bin/hello",
            tar::EntryType::Regular,
            0o755,
            b"hi",
            None,
        );
        let tar_bytes = finish(builder);

        let tmp = tempfile::tempdir().unwrap();
        let manifest = unpack_data_tar(&tar_bytes, tmp.path()).unwrap();
        assert_eq!(manifest.len(), 1);
        assert_eq!(manifest[0].path, "usr/bin/hello");
    }

    #[test]
    fn rejects_parent_directory_in_entry_path() {
        let mut builder = tar::Builder::new(Vec::new());
        append_raw(
            &mut builder,
            "../evil.txt",
            tar::EntryType::Regular,
            0o644,
            b"evil",
            None,
        );
        let tar_bytes = finish(builder);

        let tmp = tempfile::tempdir().unwrap();
        let err = format!("{:#}", unpack_data_tar(&tar_bytes, tmp.path()).unwrap_err());
        assert!(err.contains("path traversal"), "{err}");
    }

    #[test]
    fn rejects_absolute_entry_path() {
        let mut builder = tar::Builder::new(Vec::new());
        append_raw(
            &mut builder,
            "/tmp/evil.txt",
            tar::EntryType::Regular,
            0o644,
            b"evil",
            None,
        );
        let tar_bytes = finish(builder);

        let tmp = tempfile::tempdir().unwrap();
        let err = format!("{:#}", unpack_data_tar(&tar_bytes, tmp.path()).unwrap_err());
        assert!(err.contains("absolute path"), "{err}");
    }

    #[test]
    fn rejects_symlink_target_escaping_root() {
        let mut builder = tar::Builder::new(Vec::new());
        append_raw(
            &mut builder,
            "usr/bin/foo",
            tar::EntryType::Symlink,
            0o777,
            b"",
            Some("../../../etc/passwd"),
        );
        let tar_bytes = finish(builder);

        let tmp = tempfile::tempdir().unwrap();
        let err = format!("{:#}", unpack_data_tar(&tar_bytes, tmp.path()).unwrap_err());
        assert!(err.contains("escapes the package root"), "{err}");
        assert!(!tmp.path().join("usr/bin/foo").exists());
    }

    #[test]
    fn rejects_absolute_symlink_target_escaping_root() {
        let mut builder = tar::Builder::new(Vec::new());
        append_raw(
            &mut builder,
            "usr/bin/foo",
            tar::EntryType::Symlink,
            0o777,
            b"",
            Some("/../../etc/passwd"),
        );
        let tar_bytes = finish(builder);

        let tmp = tempfile::tempdir().unwrap();
        let err = format!("{:#}", unpack_data_tar(&tar_bytes, tmp.path()).unwrap_err());
        assert!(err.contains("escapes the package root"), "{err}");
    }

    #[test]
    fn rejects_writing_through_symlink() {
        let mut builder = tar::Builder::new(Vec::new());
        // `dir/link -> ..` resolves to the package root (allowed by itself).
        append_raw(
            &mut builder,
            "dir/link",
            tar::EntryType::Symlink,
            0o777,
            b"",
            Some(".."),
        );
        // Writing `dir/link/pwned` would follow the symlink back to the root
        // and write `pwned` there; that must be refused.
        append_raw(
            &mut builder,
            "dir/link/pwned",
            tar::EntryType::Regular,
            0o644,
            b"bad",
            None,
        );
        let tar_bytes = finish(builder);

        let tmp = tempfile::tempdir().unwrap();
        let err = unpack_data_tar(&tar_bytes, tmp.path())
            .unwrap_err()
            .to_string();
        assert!(err.contains("refusing to write through symlink"), "{err}");
        assert!(!tmp.path().join("pwned").exists());
    }

    #[test]
    fn rejects_hardlink_target_escape() {
        let mut builder = tar::Builder::new(Vec::new());
        append_raw(
            &mut builder,
            "hard",
            tar::EntryType::Link,
            0o644,
            b"",
            Some("../secret"),
        );
        let tar_bytes = finish(builder);

        let tmp = tempfile::tempdir().unwrap();
        let err = format!("{:#}", unpack_data_tar(&tar_bytes, tmp.path()).unwrap_err());
        assert!(err.contains("path traversal"), "{err}");
        assert!(!tmp.path().join("hard").exists());
    }

    #[test]
    fn rejects_unsupported_entry_type() {
        let mut builder = tar::Builder::new(Vec::new());
        append_raw(&mut builder, "fifo", tar::EntryType::Fifo, 0o644, b"", None);
        let tar_bytes = finish(builder);

        let tmp = tempfile::tempdir().unwrap();
        let err = unpack_data_tar(&tar_bytes, tmp.path())
            .unwrap_err()
            .to_string();
        assert!(err.contains("unsupported tar entry type"), "{err}");
    }

    #[test]
    fn rejects_non_empty_rootfs() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("existing"), b"x").unwrap();

        let err = unpack_data_tar(&empty_tar(), tmp.path())
            .unwrap_err()
            .to_string();
        assert!(err.contains("must be empty"), "{err}");
    }
}

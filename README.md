# pkgconv

A small Rust tool to convert Linux packages. **Milestone 1** implements:

```
input.deb  ->  [reader]  ->  IR + rootfs/  ->  [nFPM writer]  ->  output.pkg.tar.zst
```

It converts `.deb` packages into Arch Linux packages (`.pkg.tar.zst`) for
self-contained applications **without maintainer scripts**.

## Requirements

- Rust toolchain (edition 2024)
- [`nfpm`](https://nfpm.goreleaser.com) in `PATH` (tested with nFPM 2.49.2)
- For the integration tests: `pacman` and `bsdtar` in `PATH`

## Usage

```sh
cargo build --release

pkgconv convert path/to/app.deb -o path/to/app.pkg.tar.zst
```

Options for `convert`:

| Option | Description |
|---|---|
| `-o, --output <FILE>` | Output package path (required) |
| `--profile <NAME>` | Dependency-map source profile (default: `debian-bookworm`) |
| `--allow-unmapped` | Keep unmapped hard dependency names unchanged instead of failing (still warns) |
| `--dump-ir <FILE>` | Write the intermediate representation as JSON |
| `--map <FILE>` | Use a custom dependency-map JSON file instead of the built-in one |

Example:

```sh
pkgconv convert hello.deb -o hello.pkg.tar.zst --dump-ir hello.ir.json
```

After conversion a report is printed:

```
Converted hello.deb -> hello.pkg.tar.zst
Package: hello 1:2.3.4-5 (x86_64)
Files: 4
Mapped dependencies:
  libc6 -> glibc
Warnings:
  (none)
Dropped:
  - Recommends: libgtk-3-0 (not emitted for Arch target)
```

## Pipeline

1. **`.deb` reader** (`src/formats/deb/archive.rs`): opens the outer `ar`
   archive and decompresses `control.tar.*` / `data.tar.*` (gzip, xz, zstd, or
   plain tar), detected by magic bytes.
2. **Control parser** (`src/formats/deb/control.rs`): parses the deb822
   `control` file and rejects packages containing maintainer scripts
   (`preinst`, `postinst`, `prerm`, `postrm`, `config`).
3. **Safe rootfs unpack** (`src/rootfs.rs`): extracts `data.tar.*` into a
   temporary directory and builds a file manifest. It rejects absolute paths,
   `..` traversal, symlink escapes, writes through symlinks, unsafe hard links,
   and unsupported entry types (FIFO/device nodes).
4. **Translation** (`src/formats/deb/translate.rs`):
   - architecture map: `amd64->x86_64`, `arm64->aarch64`, `i386->i686`,
     `all->any` (other architectures error);
   - Debian version `epoch:upstream-revision` parsing and Arch
     `epoch/pkgver/pkgrel` conversion (missing revision becomes pkgrel `1`);
   - relationship parsing: comma groups, `a | b` alternatives,
     `:any`/`:native` qualifiers stripped, version operators translated
     (`<<` -> `<`, `>>` -> `>`, deprecated `<`/`>` -> `<=`/`>=`);
   - dependency-name mapping through the dependency map;
   - warnings for `~` versions (kept as-is because pacman sorts them
     differently).
5. **IR** (`src/ir.rs`): serde-serializable `PackageIR` holding metadata,
   parsed relationships, lifecycle script model, file manifest, and report.
6. **Arch writer** (`src/formats/arch/writer.rs`): builds an nFPM JSON config
   from the IR + rootfs and runs
   `nfpm package --packager archlinux --config <cfg> --target <output>` as a
   subprocess. Package scripts are never executed.

## Source layout

```text
src/
  main.rs                 CLI + conversion pipeline
  ir.rs                   shared PackageIR types
  rootfs.rs               safe unpack + manifest
  formats/
    mod.rs
    deb/
      mod.rs
      archive.rs          .deb ar container reader
      control.rs          control file parser + script rejection
      translate.rs        Debian metadata -> IR, dependency map
    arch/
      mod.rs
      writer.rs           IR -> Arch package via nFPM
```

## Dependency map format

`dependency-map.json` (embedded in the binary at compile time; use `--map` to
supply another file) has two sections:

```json
{
  "profiles": {
    "debian-bookworm": {
      "libc6": "c-library",
      "libgtk-3-0": "gtk3"
    }
  },
  "targets": {
    "archlinux": {
      "c-library": "glibc",
      "gtk3": "gtk3"
    }
  }
}
```

- `profiles.<release>` maps a source distro package name to a canonical
  capability name.
- `targets.archlinux` maps a canonical capability to the Arch package name.
- The bundled map has a small initial set of `debian-bookworm` entries. Add
  mappings there (or a custom `--map` file) when the report says a dependency
  is unmapped.
- **Hard dependencies** (`Depends`, `Pre-Depends`) fail by default if a name is
  unmapped; `--allow-unmapped` keeps the original name and warns.
- Other relationship fields (`Conflicts`, `Breaks`, `Provides`, `Replaces`,
  `Recommends`, `Suggests`) keep unmapped names unchanged and warn.

## Current limitations (Milestone 1)

- Only `.deb` -> Arch conversion; RPM and other directions are not implemented.
- Packages with maintainer scripts are rejected.
- Only `amd64`, `arm64`, `i386`, and `all` architectures are supported.
- Dependency alternatives (`a | b`) cannot be expressed in Arch dependency
  fields; the writer fails with a clear error if one is present.
- `Recommends`/`Suggests` are kept in the IR but not emitted for Arch, and are
  listed in the report as dropped.
- `Breaks` has no Arch equivalent and is listed as dropped.
- Hard links are written as regular files (nFPM Arch has no hardlink content
  type) and reported.
- File mode/mtime/owner/group names are passed to nFPM via `file_info`; temp
  rootfs files are not `chown`ed (needs privileges).
- Symlink mtime is not preserved on disk (the manifest still records header
  mtime).
- `~` in versions is kept and flagged, but pacman ordering may differ from
  Debian.
- The dependency map is intentionally small and incomplete; unknown hard
  dependencies fail unless mapped or `--allow-unmapped` is given.

## Tests

```sh
cargo test
```

- Unit tests cover the `.deb` reader, control parser/script detection, safe
  rootfs unpacking (including malicious paths/symlinks), version and
  dependency parsing, architecture mapping, dependency-map validation, IR
  translation, nFPM config generation, and RFC 3339 timestamps.
- Integration tests in `tests/convert.rs` build synthetic `.deb` fixtures,
  run the compiled `pkgconv` binary, and inspect the produced Arch package with
  `pacman` and `bsdtar`. They require `nfpm`, `pacman`, and `bsdtar`.

# pkgconv

A small Rust tool to convert Linux packages in all six cross-format
directions between `.deb`, Arch `.pkg.tar.*`, and `.rpm`:

```text
input -> [reader] -> IR + rootfs/ -> [writer: native .deb | nFPM Arch/RPM] -> output
```

Shell install scripts are carried across (deb maintainer scripts, Arch
`.INSTALL`, RPM `%pre`/`%post`/`%preun`/`%postun`) and are never executed during
conversion. They are wrapped, not rewritten, so review them.

## Requirements

- Rust toolchain (edition 2024)
- For `.rpm` input: `rpm` with `--json` support (tested with 6.0.2) and `rpm2cpio`
- For Arch or `.rpm` output: [`nfpm`](https://nfpm.goreleaser.com) in `PATH` (tested
  with nFPM 2.49.2)
- For the integration tests:
  - RPM: `rpm`, `rpm2cpio`, `cpio`, plus the tools below
  - `.deb -> Arch`: `pacman` and `bsdtar`
  - `Arch -> .deb`: `dpkg-deb` and `dpkg`
- The native `Arch -> .deb` writer itself needs no external packager.

## Usage

```sh
cargo build --release

pkgconv convert path/to/app.deb -o path/to/app.pkg.tar.zst
pkgconv convert path/to/app.pkg.tar.zst -o path/to/app.deb
pkgconv convert path/to/app.rpm -o path/to/app.pkg.tar.zst
pkgconv convert path/to/app.deb -o path/to/app.rpm
```

The input format is detected from container magic bytes; the output format is
selected by the output file extension (`.deb`, `.rpm`, or `.pkg.tar.zst` /
`.pkg.tar.xz` / `.pkg.tar.gz` / `.pkg.tar`).

Options for `convert`:

| Option | Description |
|---|---|
| `-o, --output <FILE>` | Output package path (required) |
| `--profile <NAME>` | Dependency-map source profile (default: `debian-bookworm` for `.deb` input, `archlinux` for Arch input, `fedora-40` for RPM input) |
| `--allow-unmapped` | Keep unmapped hard dependency names unchanged instead of failing (still warns) |
| `--dump-ir <FILE>` | Write the intermediate representation as JSON |
| `--map <FILE>` | Use a custom dependency-map JSON file instead of the built-in one |

Examples:

```sh
pkgconv convert hello.deb -o hello.pkg.tar.zst --dump-ir hello.ir.json
pkgconv convert hello-1.0-1-x86_64.pkg.tar.zst -o hello_1.0-1_amd64.deb
```

After conversion a report is printed, for example:

```text
Converted hello.pkg.tar.zst -> hello.deb
Package: hello 1:2.3.4-5 (x86_64)
Files: 4
Mapped dependencies:
  glibc -> libc6
Warnings:
  - Arch optdepend description text was dropped (Debian Suggests has no description field)
  - unmapped Arch package name "python" in optdepend kept unchanged
Dropped:
  - License: MIT (Arch metadata; no standard Debian control field)
  - makedepend: rust (build-time only; not emitted in .deb)
```

## Pipeline

### `.deb -> Arch`

1. **`.deb` reader** (`src/formats/deb/archive.rs`): opens the outer `ar`
   archive and decompresses `control.tar.*` / `data.tar.*` (gzip, xz, zstd, or
   plain tar), detected by magic bytes.
2. **Control parser** (`src/formats/deb/control.rs`): parses the deb822
   `control` file and extracts shell maintainer scripts (`preinst`,
   `postinst`, `prerm`, `postrm`) from `control.tar.*` as raw text. A debconf
   `config` script (no Arch equivalent) or duplicate script is rejected.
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
     differently);
   - maintainer-script translation: each Debian script body is wrapped in a
     generated hook that runs it through `sh -s -- <action> [version]` (or
     `bash`), with Debian action arguments mapped to Arch install/upgrade/
     remove arguments (details below).
5. **IR** (`src/ir.rs`): serde-serializable `PackageIR` holding metadata,
   parsed relationships, lifecycle scripts per event, file manifest, and report.
6. **Arch writer** (`src/formats/arch/writer.rs`): builds an nFPM JSON config
   from the IR + rootfs and runs
   `nfpm package --packager archlinux --config <cfg> --target <output>` as a
   subprocess. Lifecycle scripts are written to temporary files and handed to
   nFPM via `scripts` / `archlinux.scripts`; nFPM embeds them as functions in
   the package's `.INSTALL`. Package scripts are never **executed** during
   conversion.

### `Arch -> .deb`

1. **Arch reader** (`src/formats/arch/reader.rs`): decompresses the outer tar
   (zstd, xz, gzip, or plain tar, detected by magic bytes), finds and parses
   `.PKGINFO` (`key = value` lines), and reads `.INSTALL` if present. `.MTREE`/`.BUILDINFO`/`.CHANGELOG` metadata is ignored.
2. **Safe payload unpack** (`src/rootfs.rs`): uses the same safety checks as
   the `.deb` reader, skipping top-level Arch metadata entries such as
   `.PKGINFO` and `.MTREE` so they do not enter the output package.
3. **Translation** (`src/formats/arch/translate.rs`):
   - Arch version parsing (`[epoch:]pkgver-pkgrel`);
   - canonical architecture validation (`x86_64`, `aarch64`, `i686`, `any`);
   - dependency parsing (`name`, `name>=version`, `name=version`, ...);
   - mapping through the reverse dependency map (`archlinux` -> canonical ->
     `debian-bookworm`);
   - relationships: `depend` -> `Depends` (strict mapping), `conflict` ->
     `Conflicts`, `provides` -> `Provides`, `replaces` -> `Replaces`,
     `optdepend` -> `Suggests` (descriptions dropped with a warning);
   - reporting of dropped metadata (`license`, `makedepend`, `checkdepend`,
     `backup` files) and missing `packager`/`pkgdesc`.
4. **Deb writer** (`src/formats/deb/writer.rs`): natively builds the `.deb`:
   - `control.tar.gz` containing deb822 `control` with Debian architecture
     names (`x86_64->amd64`, `aarch64->arm64`, `i686->i386`, `any->all`) and
     Debian relationship/version formatting;
   - `data.tar.gz` containing the manifest files, dirs, symlinks, and hard
     links with their original mode/owner/group/mtime metadata;
   - outer `ar` archive with `debian-binary`, `control.tar.gz`, `data.tar.gz`.

### Maintainer script mapping (`.deb -> Arch`)

Debian selects an action with `$1`, while Arch calls separate `.INSTALL`
functions with version arguments. The converter generates:

| Arch hook | Debian script invocation |
|---|---|
| `pre_install` (`$1` = new version) | `preinst install` |
| `post_install` (`$1` = new version) | `postinst configure` |
| `pre_upgrade` (`$1` = new, `$2` = old) | `prerm upgrade "$1"`, then `preinst upgrade "$2"` |
| `post_upgrade` (`$1` = new, `$2` = old) | `postrm upgrade "$1"`, then `postinst configure "$2"` |
| `pre_remove` (`$1` = installed version) | `prerm remove` |
| `post_remove` (`$1` = installed version) | `postrm remove` |

The original Debian script body is embedded in a quoted heredoc and piped to
`/bin/sh -s` (or `/bin/bash -s`) for the script's `sh`/`dash`/`bash` shebang,
so its own `exit`, `set -e`, and positional parameters stay in a child shell
and cannot abort the surrounding pacman hook. Shebang flags such as `-e` are
preserved. Upgrade hooks mirror dpkg's ordering; Arch passes the new/old
versions on `$1`/`$2`. The report warns that scripts run through sh/bash,
flag Debian-only commands they reference (`dpkg`, `debconf`, `ucf`,
`update-rc.d`, ...), and note that `postrm purge` is not run.

## Source layout

```text
src/
  main.rs                 CLI + format detection + conversion pipeline
  ir.rs                   shared PackageIR types
  rootfs.rs               safe unpack + manifest (deb and Arch payloads)
  dependency.rs           shared dependency map (source profile -> capability -> target)
  formats/
    mod.rs
    rpm/                  reader.rs, translate.rs, writer.rs (nFPM)
    deb/
      mod.rs
      archive.rs          .deb ar container reader
      control.rs          control file parser + maintainer script extraction
      translate.rs        Debian metadata -> IR, dependency map, script mapping
      writer.rs           IR -> .deb (control/data tar + ar)
    arch/
      mod.rs
      reader.rs           .pkg.tar.* reader + .PKGINFO parser
      translate.rs        Arch metadata -> IR, reverse dependency map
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
    },
    "archlinux": {
      "glibc": "c-library",
      "gtk3": "gtk3"
    }
  },
  "targets": {
    "archlinux": {
      "c-library": "glibc",
      "gtk3": "gtk3"
    },
    "debian-bookworm": {
      "c-library": "libc6",
      "gtk3": "libgtk-3-0"
    }
  }
}
```

- `profiles.<release>` maps a source distro package name to a canonical
  capability name.
- `targets.<distro>` maps a canonical capability to the target package name.
- `.deb -> Arch` uses source profile `debian-bookworm` and target `archlinux`;
  `Arch -> .deb` uses source profile `archlinux` and target `debian-bookworm`.
- The bundled map has a small initial set of capabilities in both directions.
  Add mappings there (or a custom `--map` file) when the report says a
  dependency is unmapped.
- **Hard dependencies** (`Depends`/`Pre-Depends` for Debian; `depend` for
  Arch) fail by default if a name is unmapped; `--allow-unmapped` keeps the
  original name and warns.
- Other relationship fields (`Conflicts`, `Breaks`, `Provides`, `Replaces`,
  `Recommends`, `Suggests`, `optdepend`, etc.) keep unmapped names unchanged
  and warn.

## Current limitations

- **Binaries are not recompiled.** A program built against a newer `glibc` or a
  different library ABI will not run, even if the package installs.
- **The dependency map is incomplete.** Unmapped hard dependencies fail unless
  `--allow-unmapped` is given. Debian helpers such as `init-system-helpers` and
  `lsb-base` have no equivalent.
- **Self-dependencies are refused**, for example Debian's `jq` needing `libjq1`,
  which Arch ships inside `jq`.
- **RPM capabilities** that are not package names (`/bin/sh`, library sonames)
  are mapped where known and otherwise dropped under `--allow-unmapped`.
- **Scripts:** debconf `config` scripts, non-shell interpreters, and RPM
  triggers or transaction scriptlets are refused. Distro-specific tools may
  fail. Debian `purge` and error-recovery actions are not translated.
- **Upgrades:** RPM `%preun`/`%postun` run on upgrade for `.deb` output (timing
  differs slightly from RPM); Arch output runs them only on removal.
- **Ownership and file attributes:** setuid/setgid files owned by non-root are
  refused where the owner would be lost. `%ghost` files and file capabilities
  are not preserved.
- **Architectures:** x86_64, aarch64, i686, armv7h, riscv64, and any.
- The conversion report lists anything else that was changed or dropped.

## Tests

```sh
cargo test
```

Unit tests live next to the code. Integration tests in `tests/` build small
packages, run the `pkgconv` binary, and inspect the output; `tests/safety.rs`
covers unsafe or broken conversions. They need the tools listed under
Requirements.

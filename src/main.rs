//! `pkgconv` — convert Linux packages between formats.
//!
//! Supported Milestone 3 pipelines (all six cross-format directions among
//! `.deb`, Arch `.pkg.tar.*`, and scriptless `.rpm`):
//! - read the source package metadata + safely unpack its payload into a rootfs
//!   -> translate metadata into the shared IR through the dependency map ->
//!   write the target package (native `.deb` writer, nFPM Arch/RPM writers).

mod dependency;
mod formats;
mod ir;
mod rootfs;

use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};

use crate::dependency::{
    DependencyMap, PROFILE_ARCHLINUX, PROFILE_DEBIAN_BOOKWORM, PROFILE_FEDORA_40, TranslateOptions,
};
use crate::ir::PackageIR;

/// Convert Linux packages between formats.
#[derive(Parser, Debug)]
#[command(name = "pkgconv", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Convert a package from one format to another
    Convert {
        /// Input package file (e.g. app.deb, app.pkg.tar.zst, or app.rpm)
        input: PathBuf,

        /// Output package file (e.g. app.pkg.tar.zst, app.deb, or app.rpm)
        #[arg(short, long)]
        output: PathBuf,

        /// Dependency-map source profile (default: debian-bookworm for .deb
        /// input, archlinux for Arch input, fedora-40 for RPM input)
        #[arg(long)]
        profile: Option<String>,

        /// Keep unmapped hard dependencies unchanged instead of failing
        #[arg(long)]
        allow_unmapped: bool,

        /// Write the intermediate representation as JSON to this file
        #[arg(long, value_name = "FILE")]
        dump_ir: Option<PathBuf>,

        /// Use a custom dependency-map JSON file instead of the built-in map
        #[arg(long, value_name = "FILE")]
        map: Option<PathBuf>,
    },
}

/// Detected input package format (by container magic bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputFormat {
    Deb,
    Arch,
    Rpm,
}

/// Detected output package format (by file name extension).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    Deb,
    Arch,
    Rpm,
}

fn main() {
    if let Err(err) = try_main() {
        // `{:#}` prints the whole anyhow context chain on one line.
        eprintln!("error: {err:#}");
        std::process::exit(1);
    }
}

fn try_main() -> Result<()> {
    let cli = Cli::parse();
    run(cli)
}

fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Convert {
            input,
            output,
            profile,
            allow_unmapped,
            dump_ir,
            map,
        } => convert(
            &input,
            &output,
            profile.as_deref(),
            allow_unmapped,
            dump_ir.as_deref(),
            map.as_deref(),
        ),
    }
}

/// Runs the conversion pipeline selected by the input and output formats.
fn convert(
    input: &Path,
    output: &Path,
    profile: Option<&str>,
    allow_unmapped: bool,
    dump_ir: Option<&Path>,
    map_path: Option<&Path>,
) -> Result<()> {
    let input_format = detect_input_format(input)?;
    let output_format = detect_output_format(output)?;

    let (default_profile, target_profile) = match (input_format, output_format) {
        (InputFormat::Deb, OutputFormat::Arch) => (PROFILE_DEBIAN_BOOKWORM, PROFILE_ARCHLINUX),
        (InputFormat::Deb, OutputFormat::Rpm) => (PROFILE_DEBIAN_BOOKWORM, PROFILE_FEDORA_40),
        (InputFormat::Arch, OutputFormat::Deb) => (PROFILE_ARCHLINUX, PROFILE_DEBIAN_BOOKWORM),
        (InputFormat::Arch, OutputFormat::Rpm) => (PROFILE_ARCHLINUX, PROFILE_FEDORA_40),
        (InputFormat::Rpm, OutputFormat::Deb) => (PROFILE_FEDORA_40, PROFILE_DEBIAN_BOOKWORM),
        (InputFormat::Rpm, OutputFormat::Arch) => (PROFILE_FEDORA_40, PROFILE_ARCHLINUX),
        _ => bail!(
            "unsupported conversion from {} input to {} output \
             (supported cross-format directions: .deb, Arch, and .rpm in any order)",
            input_format_label(input_format),
            output_format_label(output_format)
        ),
    };
    let source_profile = profile.unwrap_or(default_profile);
    let options = TranslateOptions { allow_unmapped };

    let work = tempfile::tempdir().context("failed to create temporary working directory")?;
    let rootfs = work.path().join("rootfs");

    // 1-4. Read the source package, safely unpack its payload, load the
    //      dependency map, and translate metadata into the shared IR.
    let mut ir = match input_format {
        InputFormat::Deb => {
            let package = formats::deb::archive::read_deb(input)?;
            let control = formats::deb::control::parse_control_tar(&package.control_tar)
                .with_context(|| {
                    format!("failed to parse control archive of {}", input.display())
                })?;
            let manifest = rootfs::unpack_data_tar(&package.data_tar, &rootfs)
                .with_context(|| format!("failed to unpack payload of {}", input.display()))?;
            let dependency_map = load_dependency_map(source_profile, target_profile, map_path)?;
            formats::deb::translate::translate_deb(&control, manifest, &dependency_map, &options)
                .with_context(|| format!("failed to translate metadata of {}", input.display()))?
        }
        InputFormat::Arch => {
            let package = formats::arch::reader::read_arch_package(input)?;
            let manifest = rootfs::unpack_arch_payload(&package.payload_tar, &rootfs)
                .with_context(|| format!("failed to unpack payload of {}", input.display()))?;
            let dependency_map = load_dependency_map(source_profile, target_profile, map_path)?;
            formats::arch::translate::translate_arch(
                &package.pkginfo,
                package.install_script.as_deref(),
                manifest,
                &dependency_map,
                &options,
            )
            .with_context(|| format!("failed to translate metadata of {}", input.display()))?
        }
        InputFormat::Rpm => {
            let package = formats::rpm::reader::read_rpm_package(input)?;
            let manifest = rootfs::unpack_rpm_cpio(&package.payload_cpio, &rootfs)
                .with_context(|| format!("failed to unpack payload of {}", input.display()))?;
            let dependency_map = load_dependency_map(source_profile, target_profile, map_path)?;
            formats::rpm::translate::translate_rpm(
                &package.metadata,
                manifest,
                &dependency_map,
                &options,
            )
            .with_context(|| format!("failed to translate metadata of {}", input.display()))?
        }
    };

    // A library split out on the source distro may be part of the main package
    // on the target. Installing the result would replace the real package
    // with one that lacks those files.
    let self_dependency = ir
        .relations
        .pre_depends
        .iter()
        .chain(&ir.relations.depends)
        .any(|group| group.alternatives.iter().all(|dep| dep.name == ir.name));
    if self_dependency {
        bail!(
            "{:?} would depend on itself after mapping: the target distro ships those files \
             in its own {:?} package, so install that instead of converting this one",
            ir.name,
            ir.name
        );
    }

    // 5. Write the target package and fold writer notes into the report.
    let writer_notes = match output_format {
        OutputFormat::Deb => formats::deb::writer::write_deb_package(&ir, &rootfs, output)
            .with_context(|| format!("failed to write output package {}", output.display()))?,
        OutputFormat::Arch => formats::arch::writer::write_arch_package(&ir, &rootfs, output)
            .with_context(|| format!("failed to write output package {}", output.display()))?,
        OutputFormat::Rpm => formats::rpm::writer::write_rpm_package(&ir, &rootfs, output)
            .with_context(|| format!("failed to write output package {}", output.display()))?,
    };
    ir.report.dropped.extend(writer_notes);

    // Optionally dump the IR as JSON for debugging/inspection.
    if let Some(path) = dump_ir {
        let json = serde_json::to_string_pretty(&ir).context("failed to serialize IR to JSON")?;
        std::fs::write(path, format!("{json}\n"))
            .with_context(|| format!("failed to write IR to {}", path.display()))?;
    }

    // Print the conversion report (mappings, warnings, dropped items).
    print_report(input, output, &ir);
    Ok(())
}

/// Loads the built-in or custom dependency map for the selected profiles.
fn load_dependency_map(
    source_profile: &str,
    target_profile: &str,
    map_path: Option<&Path>,
) -> Result<DependencyMap> {
    match map_path {
        Some(path) => {
            let json = std::fs::read_to_string(path)
                .with_context(|| format!("failed to read dependency map {}", path.display()))?;
            DependencyMap::from_json(&json, source_profile, target_profile)
                .with_context(|| format!("invalid dependency map {}", path.display()))
        }
        None => DependencyMap::builtin(source_profile, target_profile).with_context(|| {
            format!("failed to load built-in dependency map for profile {source_profile:?}")
        }),
    }
}

/// Detects the input package format from its leading container magic bytes,
/// with a file-extension fallback for unusual/empty files.
fn detect_input_format(path: &Path) -> Result<InputFormat> {
    let mut file = std::fs::File::open(path)
        .with_context(|| format!("failed to open input package {}", path.display()))?;
    let mut header = [0u8; 512];
    let read = file
        .read(&mut header)
        .with_context(|| format!("failed to read header of {}", path.display()))?;
    let bytes = &header[..read];

    if bytes.starts_with(b"!<arch>\n") {
        return Ok(InputFormat::Deb);
    }
    if bytes.starts_with(&[0xed, 0xab, 0xee, 0xdb]) {
        return Ok(InputFormat::Rpm);
    }
    if bytes.starts_with(&[0x28, 0xb5, 0x2f, 0xfd])
        || bytes.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0x00])
        || bytes.starts_with(&[0x1f, 0x8b])
        || (bytes.len() >= 262 && &bytes[257..262] == b"ustar")
    {
        return Ok(InputFormat::Arch);
    }

    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    if name.ends_with(".deb") {
        Ok(InputFormat::Deb)
    } else if name.ends_with(".rpm") {
        Ok(InputFormat::Rpm)
    } else if is_arch_package_name(name) {
        Ok(InputFormat::Arch)
    } else {
        bail!(
            "cannot detect input package format from {} \
             (expected a .deb, Arch .pkg.tar.*, or .rpm package)",
            path.display()
        )
    }
}

/// Detects the output package format from the output file name extension.
fn detect_output_format(path: &Path) -> Result<OutputFormat> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .with_context(|| format!("output path has no file name: {}", path.display()))?;
    if name.ends_with(".deb") {
        Ok(OutputFormat::Deb)
    } else if name.ends_with(".rpm") {
        Ok(OutputFormat::Rpm)
    } else if is_arch_package_name(name) {
        Ok(OutputFormat::Arch)
    } else {
        bail!(
            "cannot detect output package format from {name:?} \
             (use a .deb, .rpm, or .pkg.tar.zst/.pkg.tar.xz/.pkg.tar.gz/.pkg.tar extension)"
        )
    }
}

fn is_arch_package_name(name: &str) -> bool {
    name.ends_with(".pkg.tar.zst")
        || name.ends_with(".pkg.tar.xz")
        || name.ends_with(".pkg.tar.gz")
        || name.ends_with(".pkg.tar")
}

fn input_format_label(format: InputFormat) -> &'static str {
    match format {
        InputFormat::Deb => ".deb",
        InputFormat::Arch => "Arch",
        InputFormat::Rpm => ".rpm",
    }
}

fn output_format_label(format: OutputFormat) -> &'static str {
    match format {
        OutputFormat::Deb => ".deb",
        OutputFormat::Arch => "Arch",
        OutputFormat::Rpm => ".rpm",
    }
}

/// Prints a human-readable conversion report to stdout.
fn print_report(input: &Path, output: &Path, ir: &PackageIR) {
    println!("Converted {} -> {}", input.display(), output.display());
    println!(
        "Package: {} {} ({})",
        ir.name, ir.version.raw, ir.architecture
    );
    println!("Files: {}", ir.files.len());

    println!("Mapped dependencies:");
    if ir.report.mapped_dependencies.is_empty() {
        println!("  (none)");
    } else {
        for mapping in &ir.report.mapped_dependencies {
            println!("  {} -> {}", mapping.from, mapping.to);
        }
    }

    println!("Warnings:");
    if ir.report.warnings.is_empty() {
        println!("  (none)");
    } else {
        for warning in &ir.report.warnings {
            println!("  - {warning}");
        }
    }

    println!("Dropped:");
    if ir.report.dropped.is_empty() {
        println!("  (none)");
    } else {
        for item in &ir.report.dropped {
            println!("  - {item}");
        }
    }
}

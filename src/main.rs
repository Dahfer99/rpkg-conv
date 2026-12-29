//! `pkgconv` — convert Linux packages between formats.
//!
//! Milestone 1 pipeline: `.deb` -> read container -> parse control metadata
//! -> safe rootfs unpack -> translate to IR -> write Arch package with nFPM.

mod formats;
mod ir;
mod rootfs;

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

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
        /// Input package file (e.g. app.deb)
        input: PathBuf,

        /// Output package file (e.g. app.pkg.tar.zst)
        #[arg(short, long)]
        output: PathBuf,

        /// Dependency-map source profile (distro release)
        #[arg(long, default_value_t = formats::deb::translate::DEFAULT_PROFILE.to_string())]
        profile: String,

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
            &profile,
            allow_unmapped,
            dump_ir.as_deref(),
            map.as_deref(),
        ),
    }
}

/// Runs the full `.deb` -> Arch conversion pipeline.
fn convert(
    input: &Path,
    output: &Path,
    profile: &str,
    allow_unmapped: bool,
    dump_ir: Option<&Path>,
    map_path: Option<&Path>,
) -> Result<()> {
    // 1. Read the outer `ar` archive and decompress control/data tarballs.
    let package = formats::deb::archive::read_deb(input)?;

    // 2. Parse `control` metadata and extract shell maintainer scripts
    //    (debconf `config` scripts are rejected as untranslatable).
    let control = formats::deb::control::parse_control_tar(&package.control_tar)
        .with_context(|| format!("failed to parse control archive of {}", input.display()))?;

    // 3. Safely unpack `data.tar.*` into a temporary rootfs and build manifest.
    let work = tempfile::tempdir().context("failed to create temporary working directory")?;
    let rootfs = work.path().join("rootfs");
    let manifest = rootfs::unpack_data_tar(&package.data_tar, &rootfs)
        .with_context(|| format!("failed to unpack payload of {}", input.display()))?;

    // 4. Load the dependency map: custom JSON file or built-in map.
    let dependency_map = match map_path {
        Some(path) => {
            let json = std::fs::read_to_string(path)
                .with_context(|| format!("failed to read dependency map {}", path.display()))?;
            formats::deb::translate::DependencyMap::from_json(
                &json,
                profile,
                formats::deb::translate::DEFAULT_TARGET,
            )
            .with_context(|| format!("invalid dependency map {}", path.display()))?
        }
        None => formats::deb::translate::DependencyMap::builtin(
            profile,
            formats::deb::translate::DEFAULT_TARGET,
        )
        .with_context(|| {
            format!("failed to load built-in dependency map for profile {profile:?}")
        })?,
    };

    // 5. Normalize Debian metadata into the intermediate representation.
    let mut ir = formats::deb::translate::translate_deb(
        &control,
        manifest,
        &dependency_map,
        &formats::deb::translate::TranslateOptions { allow_unmapped },
    )
    .with_context(|| format!("failed to translate metadata of {}", input.display()))?;

    // 6. Write the Arch package with nFPM and fold writer notes into report.
    let writer_notes = formats::arch::writer::write_arch_package(&ir, &rootfs, output)
        .with_context(|| format!("failed to write output package {}", output.display()))?;
    ir.report.dropped.extend(writer_notes);

    // 7. Optionally dump the IR as JSON for debugging/inspection.
    if let Some(path) = dump_ir {
        let json = serde_json::to_string_pretty(&ir).context("failed to serialize IR to JSON")?;
        std::fs::write(path, format!("{json}\n"))
            .with_context(|| format!("failed to write IR to {}", path.display()))?;
    }

    // 8. Print the conversion report (mappings, warnings, dropped items).
    print_report(input, output, &ir);
    Ok(())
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

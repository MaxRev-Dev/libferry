use std::{
    fs,
    path::{Path, PathBuf},
    process::ExitCode,
};

use clap::{Args, Parser, Subcommand, ValueEnum};
use libferry::config::{ConfigPatch, Preset, RenameMode, RenamePatch, Seed};
use libferry::model::{BinaryFormat, Diagnostic, Severity};
use libferry::{Config, Error, Plan, Result, Target, apply, check, plan};

#[derive(Parser)]
#[command(
    name = "libferry",
    version,
    about = "Plan, stage and verify native library bundles"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Discover the required dependency closure and save a read-only plan.
    Plan {
        #[command(flatten)]
        settings: Settings,
        /// Native entry file to bundle (repeatable).
        #[arg(long = "seed")]
        seeds: Vec<PathBuf>,
        /// Directory of target libraries to search in order (repeatable).
        #[arg(long = "search-root")]
        search_roots: Vec<PathBuf>,
        /// Directory containing target Visual C++ redistributables (repeatable).
        #[arg(long = "redist-root")]
        redist_roots: Vec<PathBuf>,
        /// Allow edits that remove Authenticode signatures from PE files.
        #[arg(long)]
        allow_pe_signature_loss: bool,
        /// Allow replacing Mach-O signatures and entitlements with ad-hoc signatures.
        #[arg(long)]
        allow_macho_signature_loss: bool,
        /// Saved plan JSON path (must not already exist).
        #[arg(long)]
        plan_file: PathBuf,
    },
    /// Apply a saved plan to a new output directory.
    Apply {
        /// Path to the saved plan JSON to apply.
        #[arg(long)]
        plan_file: PathBuf,
    },
    /// Check an existing bundle independently.
    Check {
        #[command(flatten)]
        settings: Settings,
        /// Emit the structured check report as JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum CliRenameMode {
    None,
    Suffix,
    Hash,
}

impl From<CliRenameMode> for RenameMode {
    fn from(mode: CliRenameMode) -> Self {
        match mode {
            CliRenameMode::None => Self::None,
            CliRenameMode::Suffix => Self::Suffix,
            CliRenameMode::Hash => Self::Hash,
        }
    }
}

#[derive(Args)]
struct Settings {
    /// Required target RID (CLI or config): linux-x64, linux-arm64, osx-x64, osx-arm64, win-x64, win-arm64.
    #[arg(long)]
    target: Option<Target>,
    /// Bundle directory (new for plan, existing for check; required via CLI or config).
    #[arg(long)]
    output: Option<PathBuf>,
    /// Built-in preset name (flat, nuget, jni, macos-app, appdir) or custom TOML path.
    #[arg(long, default_value = "flat")]
    preset: String,
    /// Optional strict v1 TOML configuration overriding preset values.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Rename internal bundled libraries, preserving entry/keep names. For check, repeat the setting used for plan to find unrenamed copies.
    #[arg(long, value_enum)]
    rename: Option<CliRenameMode>,
    /// Fixed hyphenated suffix (e.g. -vendor); implies suffix rename mode.
    #[arg(long, allow_hyphen_values = true)]
    suffix: Option<String>,
    /// Basename glob exempt from renaming (repeatable).
    #[arg(long = "keep")]
    keep: Vec<String>,
    /// Leave executables without a library search path (RUNPATH on Linux, LC_RPATH on macOS). Whoever starts them must supply the library folder. For check, repeat the setting used for plan.
    #[arg(long)]
    omit_executable_search_path: bool,
}

fn configuration(
    settings: Settings,
    seeds: Vec<PathBuf>,
    roots: Vec<PathBuf>,
    redist_roots: Vec<PathBuf>,
    allow_pe_signature_loss: bool,
    allow_macho_signature_loss: bool,
) -> Result<Config> {
    let cwd = std::env::current_dir().map_err(|e| Error::new(format!("current directory: {e}")))?;
    let file = settings
        .config
        .map(|path| {
            let path = cwd.join(path);
            let text = fs::read_to_string(&path)
                .map_err(|e| Error::new(format!("read config {}: {e}", path.display())))?;
            ConfigPatch::from_toml(
                &text,
                path.parent()
                    .ok_or_else(|| Error::new("config has no parent directory"))?,
            )
        })
        .transpose()?;
    let preset = match Preset::builtin(&settings.preset)? {
        Some(preset) => preset,
        None => {
            let path = cwd.join(&settings.preset);
            let text = fs::read_to_string(&path)
                .map_err(|e| Error::new(format!("read preset {}: {e}", path.display())))?;
            Preset::from_toml(&text)?
        }
    };
    Config::merge(
        &preset,
        file,
        ConfigPatch {
            target: settings.target,
            output: settings.output,
            seeds: (!seeds.is_empty()).then(|| {
                seeds
                    .into_iter()
                    .map(|path| Seed {
                        path,
                        role: None,
                        destination: None,
                    })
                    .collect()
            }),
            search_roots: (!roots.is_empty()).then_some(roots),
            redist_roots: (!redist_roots.is_empty()).then_some(redist_roots),
            allow_pe_signature_loss: allow_pe_signature_loss.then_some(true),
            allow_macho_signature_loss: allow_macho_signature_loss.then_some(true),
            omit_executable_search_path: settings.omit_executable_search_path.then_some(true),
            rename: Some(RenamePatch {
                mode: settings
                    .rename
                    .map(Into::into)
                    .or_else(|| settings.suffix.as_ref().map(|_| RenameMode::Suffix)),
                suffix: settings.suffix,
                keep: (!settings.keep.is_empty()).then_some(settings.keep),
            }),
            ..Default::default()
        },
        &cwd,
    )
}

fn finding(diagnostic: Diagnostic) {
    let label = match diagnostic.severity {
        Severity::Warning => "warning",
        Severity::Error => "error",
    };
    eprintln!("{label}: {}", Error(diagnostic));
}

fn read_plan(path: &Path) -> Result<Plan> {
    let json = fs::read_to_string(path)
        .map_err(|e| Error::new(format!("read plan {}: {e}", path.display())))?;
    Plan::from_json(&json)
}

fn run(command: Commands) -> std::result::Result<ExitCode, (u8, Error)> {
    let operation = |error| (1, error);
    let config_error = |error| (2, error);
    match command {
        Commands::Plan {
            settings,
            seeds,
            search_roots,
            redist_roots,
            allow_pe_signature_loss,
            allow_macho_signature_loss,
            plan_file,
        } => {
            let config = configuration(
                settings,
                seeds,
                search_roots,
                redist_roots,
                allow_pe_signature_loss,
                allow_macho_signature_loss,
            )
            .map_err(config_error)?;
            if config.seeds.is_empty()
                && !config
                    .extras
                    .iter()
                    .any(|extra| extra.kind == libferry::config::ExtraKind::Plugin)
            {
                return Err(config_error(Error::new(
                    "at least one --seed, configured seed or native plugin extra is required",
                )));
            }
            let plan = plan(&config).map_err(operation)?;
            let path = std::env::current_dir()
                .map_err(|e| operation(Error::new(format!("current directory: {e}"))))?
                .join(plan_file);
            plan.save(&path).map_err(operation)?;
            for warning in plan.warnings {
                finding(warning);
            }
            println!(
                "Planned {} files for {} in {}",
                plan.files.len(),
                plan.target,
                path.display()
            );
            let native = plan
                .files
                .iter()
                .filter(|f| f.kind == libferry::model::FileKind::Native);
            if plan.target.format() == BinaryFormat::Pe {
                use libferry::model::PeEditBackend::*;
                let count = |method| {
                    native
                        .clone()
                        .filter(|f| f.edits.pe_backend == method)
                        .count()
                };
                println!(
                    "PE edits: {} unchanged, {} in-place, {} appended section, {} padding, {} LIEF rebuild",
                    count(None),
                    count(Some(InPlace)),
                    count(Some(AppendedSection)),
                    count(Some(SectionPadding)),
                    count(Some(LiefRebuild))
                );
            }
            println!(
                "Signing: {} ad-hoc, {} remove Authenticode, {} unchanged",
                native.clone().filter(|f| f.sign).count(),
                native
                    .clone()
                    .filter(|f| f.edits.remove_pe_signature)
                    .count(),
                native
                    .filter(|f| !f.sign && !f.edits.remove_pe_signature)
                    .count(),
            );
            Ok(ExitCode::SUCCESS)
        }
        Commands::Apply { plan_file } => {
            let plan = read_plan(&plan_file).map_err(operation)?;
            for warning in &plan.warnings {
                finding(warning.clone());
            }
            apply(&plan).map_err(operation)?;
            println!(
                "Staged and verified {} files in {}",
                plan.files.len(),
                plan.output_root.display()
            );
            Ok(ExitCode::SUCCESS)
        }
        Commands::Check { settings, json } => {
            let config = configuration(settings, Vec::new(), Vec::new(), Vec::new(), false, false)
                .map_err(config_error)?;
            let report = check(&config).map_err(operation)?;
            let success = report.success();
            if json {
                let text = serde_json::to_string_pretty(&report)
                    .map_err(|e| operation(Error::new(format!("render check report: {e}"))))?;
                println!("{text}");
            } else {
                let errors = report
                    .findings
                    .iter()
                    .filter(|f| f.severity == Severity::Error)
                    .count();
                let warnings = report.findings.len() - errors;
                for item in report.findings {
                    finding(item);
                }
                if success {
                    println!("Bundle check passed: {}", config.output.display());
                } else {
                    eprintln!("Bundle check failed: {errors} errors, {warnings} warnings");
                }
            }
            Ok(if success {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
    }
}

fn main() -> ExitCode {
    match run(Cli::parse().command) {
        Ok(status) => status,
        Err((status, error)) => {
            eprintln!("error: {error}");
            ExitCode::from(status)
        }
    }
}

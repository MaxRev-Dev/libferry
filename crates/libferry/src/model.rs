//! Backend-neutral target, metadata, diagnostics and saved-plan types.

use std::{
    collections::BTreeSet,
    fmt, io,
    path::{Path, PathBuf},
    str::FromStr,
    sync::Arc,
};

use serde::{Deserialize, Serialize};

use crate::config::Config;

/// Defines the version field of one file format. Each format has its own type, so that
/// a new version of one does not affect the others.
macro_rules! format_version {
    ($(#[$doc:meta])* $name:ident = $current:literal, $invalid:path) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[serde(try_from = "u32", into = "u32")]
        #[non_exhaustive]
        pub struct $name;

        impl TryFrom<u32> for $name {
            type Error = $crate::Error;

            fn try_from(version: u32) -> $crate::Result<Self> {
                if version == $current {
                    Ok(Self)
                } else {
                    Err($invalid(format!(
                        "unsupported schema version {version}; expected {}",
                        $current
                    )))
                }
            }
        }

        impl From<$name> for u32 {
            fn from(_: $name) -> Self {
                $current
            }
        }
    };
}
pub(crate) use format_version;

format_version! {
    /// The `schema_version` of a saved [`Plan`]. Only version 1 exists.
    ///
    /// ```
    /// use libferry::model::PlanVersion;
    ///
    /// assert_eq!(u32::from(PlanVersion::default()), 1);
    /// assert!(PlanVersion::try_from(2).is_err());
    /// ```
    PlanVersion = 1, invalid_plan
}

/// A canonical supported target, independent of the host.
///
/// Runtime identifiers parse with [`FromStr`] and print with [`fmt::Display`].
///
/// ```
/// use libferry::Target;
///
/// let target: Target = "linux-arm64".parse()?;
/// assert_eq!(target, Target::LinuxArm64);
/// assert_eq!(target.to_string(), "linux-arm64");
/// assert!("linux-musl-x64".parse::<Target>().is_err());
/// # Ok::<(), libferry::Error>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Target {
    /// `linux-x64`: 64-bit x86 Linux with glibc.
    #[serde(rename = "linux-x64")]
    LinuxX64,
    /// `linux-arm64`: 64-bit Arm Linux with glibc.
    #[serde(rename = "linux-arm64")]
    LinuxArm64,
    /// `osx-x64`: 64-bit x86 macOS.
    #[serde(rename = "osx-x64")]
    OsxX64,
    /// `osx-arm64`: 64-bit Arm macOS.
    #[serde(rename = "osx-arm64")]
    OsxArm64,
    /// `win-x64`: 64-bit x86 Windows.
    #[serde(rename = "win-x64")]
    WinX64,
    /// `win-arm64`: 64-bit Arm Windows.
    #[serde(rename = "win-arm64")]
    WinArm64,
}

pub(crate) fn case_key(name: &str, insensitive: bool) -> String {
    if insensitive {
        name.to_lowercase()
    } else {
        name.to_owned()
    }
}

impl Target {
    /// Destination names must not collide on the target's usual filesystem,
    /// independently of the filesystem used to create the plan.
    pub(crate) fn destination_key(self, name: &str) -> String {
        case_key(name, self.os() != TargetOs::Linux)
    }

    /// Operating system of the target.
    pub fn os(self) -> TargetOs {
        match self {
            Self::LinuxX64 | Self::LinuxArm64 => TargetOs::Linux,
            Self::OsxX64 | Self::OsxArm64 => TargetOs::Macos,
            Self::WinX64 | Self::WinArm64 => TargetOs::Windows,
        }
    }

    /// CPU architecture of the target.
    pub fn architecture(self) -> Architecture {
        match self {
            Self::LinuxX64 | Self::OsxX64 | Self::WinX64 => Architecture::X64,
            Self::LinuxArm64 | Self::OsxArm64 | Self::WinArm64 => Architecture::Arm64,
        }
    }

    /// ABI implied by the operating system. Linux means GNU (glibc).
    pub fn abi(self) -> Abi {
        match self.os() {
            TargetOs::Linux => Abi::Gnu,
            TargetOs::Macos => Abi::Darwin,
            TargetOs::Windows => Abi::Windows,
        }
    }

    /// Native binary format the target loads.
    pub fn format(self) -> BinaryFormat {
        match self.os() {
            TargetOs::Linux => BinaryFormat::Elf,
            TargetOs::Macos => BinaryFormat::MachO,
            TargetOs::Windows => BinaryFormat::Pe,
        }
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::LinuxX64 => "linux-x64",
            Self::LinuxArm64 => "linux-arm64",
            Self::OsxX64 => "osx-x64",
            Self::OsxArm64 => "osx-arm64",
            Self::WinX64 => "win-x64",
            Self::WinArm64 => "win-arm64",
        })
    }
}

impl FromStr for Target {
    type Err = Error;

    fn from_str(rid: &str) -> Result<Self> {
        match rid {
            "linux-x64" => Ok(Self::LinuxX64),
            "linux-arm64" => Ok(Self::LinuxArm64),
            "osx-x64" => Ok(Self::OsxX64),
            "osx-arm64" => Ok(Self::OsxArm64),
            "win-x64" => Ok(Self::WinX64),
            "win-arm64" => Ok(Self::WinArm64),
            _ => Err(invalid_config(format!("unsupported target {rid:?}"))),
        }
    }
}

/// Operating system family of a [`Target`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum TargetOs {
    /// Linux.
    Linux,
    /// macOS.
    Macos,
    /// Windows.
    Windows,
}

/// Supported CPU architectures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Architecture {
    /// x86-64.
    X64,
    /// AArch64.
    Arm64,
}

/// Binary interface of a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Abi {
    /// Linux with glibc.
    Gnu,
    /// macOS.
    Darwin,
    /// Windows.
    Windows,
}

/// Native object file format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum BinaryFormat {
    /// Linux ELF.
    Elf,
    /// macOS Mach-O.
    MachO,
    /// Windows PE.
    Pe,
}

/// How a bundle member is used. It selects the default [`Layout`](crate::config::Layout) directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum FileRole {
    /// A shared library.
    Library,
    /// A program.
    Executable,
    /// A library the application loads at run time.
    Plugin,
    /// A file that is copied unchanged.
    Data,
}

/// Whether a planned file is inspected as a binary or only copied. There is no third
/// way, so matches can be exhaustive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    /// An ELF, PE or Mach-O file.
    Native,
    /// Any other file. Native binaries are rejected as data.
    Data,
}

/// The loader mechanism that names a dependency.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ImportKind {
    /// An ordinary load-time dependency.
    Normal,
    /// A PE delay-load import.
    Delay,
    /// A library named by a forwarded PE export.
    Forward,
    /// A Mach-O weak library, which may be absent at run time.
    Weak,
    /// A Mach-O re-exported library.
    ReExport,
    /// A Mach-O upward dependency.
    Upward,
}

/// A dependency entry of a planned file and how it was resolved.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct ResolvedImport {
    /// Original name in the source binary, before any rename.
    pub name: String,
    /// Loader mechanism of the entry.
    pub kind: ImportKind,
    /// Where the dependency comes from.
    pub resolution: DependencyResolution,
}

/// Outcome of resolving one import.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[non_exhaustive]
pub enum DependencyResolution {
    /// Satisfied by another file in the bundle.
    #[non_exhaustive]
    Bundled {
        /// Bundle-relative `/`-separated path of the provider.
        destination: String,
    },
    /// Left to the target system by a policy rule. It is not copied.
    #[non_exhaustive]
    System {
        /// Identifier of the matching rule, or `user-exclude:PATTERN`.
        rule: String,
    },
    /// A Mach-O weak dependency that was not found.
    #[non_exhaustive]
    MissingWeak {
        /// Why the dependency was left out.
        reason: String,
    },
}

/// A recorded change to one dependency name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct ImportRename {
    /// Name currently stored in the binary.
    pub old_name: String,
    /// Name to write.
    pub new_name: String,
    /// Selects the entry when the same name is used by several mechanisms.
    pub kind: ImportKind,
}

/// Renames the library in an ELF version requirement record. It must match an [`ImportRename`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct VersionDependencyChange {
    /// Library name currently in the record.
    pub old_name: String,
    /// Library name to write.
    pub new_name: String,
}

/// How PE names are rewritten. [`plan`](crate::plan()) chooses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum PeEditBackend {
    /// New names fit in the space of the old ones.
    InPlace,
    /// Longer names go in a new read-only section.
    AppendedSection,
    /// Longer names go in zero-filled padding of a read-only section.
    SectionPadding,
    /// LIEF rebuilds the import or export data. This is the last resort.
    LiefRebuild,
}

/// Recorded binary edits. None means the original identity or paths remain
/// unchanged; an empty replacement path list means remove existing paths.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct Edits {
    /// Dependency names to change.
    pub imports: Vec<ImportRename>,
    /// New SONAME, install ID or PE export name.
    pub self_identity: Option<String>,
    /// New ELF `DT_RUNPATH` or Mach-O `LC_RPATH` entries.
    pub lookup_paths: Option<Vec<String>>,
    /// ELF version records to rename with their imports.
    pub version_dependencies: Vec<VersionDependencyChange>,
    /// Architecture to keep when thinning a fat Mach-O input.
    pub select_slice: Option<Architecture>,
    /// Drop the PE certificate. Requires consent in the config.
    pub remove_pe_signature: bool,
    /// PE editing method, when names need rewriting.
    pub pe_backend: Option<PeEditBackend>,
    /// Why longer PE names required a fallback from the in-place editor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pe_fallback_reason: Option<String>,
}

/// One file of the bundle and every action to take on it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct PlannedFile {
    /// Absolute host path of the input file.
    pub source: PathBuf,
    /// SHA-256 of the input as 64 lowercase hex characters.
    pub sha256: String,
    /// Portable slash-separated path relative to the output root.
    pub destination: String,
    /// Native binary or data.
    pub kind: FileKind,
    /// Role in the bundle. `Data` if and only if the kind is data.
    pub role: FileRole,
    /// Resolution of every dependency entry. Empty for data.
    pub imports: Vec<ResolvedImport>,
    /// Binary changes to make. Default for data.
    pub edits: Edits,
    /// Ad-hoc sign the file after editing (Mach-O only).
    pub sign: bool,
    /// Signing replaces a non-ad-hoc signature or entitlements. Requires consent in the config.
    #[serde(default)]
    pub replaces_macho_signature: bool,
}

/// A reviewed, serializable description of a bundle, made by [`plan`](crate::plan()).
///
/// Get one from [`plan`](crate::plan()) or [`Plan::from_json`]. A plan holds absolute
/// host paths. Use it on the filesystem where it was made.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct Plan {
    /// Plan format version.
    pub schema_version: PlanVersion,
    /// Version of the built-in policy data. A different version is rejected, so re-run planning.
    #[serde(default)]
    pub policy_version: u32,
    /// Target platform. Must equal `config.target`.
    pub target: Target,
    /// Absolute host directory to create. Must equal `config.output`.
    pub output_root: PathBuf,
    /// Effective configuration, with data directory extras expanded into files.
    pub config: Config,
    /// Bundle members.
    pub files: Vec<PlannedFile>,
    /// Problems found while planning that do not stop it.
    pub warnings: Vec<Diagnostic>,
}

// Increment whenever reviewed policy data of an existing target changes.
const POLICY_DATA_VERSION: u32 = 4;

impl Plan {
    /// Builds a plan for the current policy version, validates it and sorts it. The
    /// target and output root are taken from `config`.
    pub(crate) fn new(
        config: Config,
        files: Vec<PlannedFile>,
        warnings: Vec<Diagnostic>,
    ) -> Result<Self> {
        let mut plan = Self {
            schema_version: PlanVersion,
            policy_version: POLICY_DATA_VERSION,
            target: config.target,
            output_root: config.output.clone(),
            config,
            files,
            warnings,
        };
        plan.validate()?;
        plan.sort();
        Ok(plan)
    }

    /// Validate and canonicalize ordering before saving the versioned plan.
    ///
    /// Returns pretty-printed JSON. The order of entries is deterministic.
    ///
    /// # Errors
    ///
    /// Fails when the plan is invalid or cannot be serialized, for example because
    /// a path is not UTF-8.
    pub fn to_json(&self) -> Result<String> {
        self.validate()?;
        let mut plan = self.clone();
        plan.sort();
        serde_json::to_string_pretty(&plan)
            .map_err(|e| invalid_plan(format!("serialize plan: {e}")))
    }

    /// Parse strict schema v1 and reject malformed structural decisions.
    ///
    /// The parsed plan is validated and sorted. No files are inspected.
    ///
    /// # Errors
    ///
    /// Fails on bad JSON, unknown fields, another schema or policy version, or a
    /// plan that [`Plan::validate`] rejects.
    pub fn from_json(json: &str) -> Result<Self> {
        let mut plan: Self =
            serde_json::from_str(json).map_err(|e| invalid_plan(format!("parse plan: {e}")))?;
        plan.validate()?;
        plan.sort();
        Ok(plan)
    }

    /// Checks the plan for internal consistency without touching files.
    ///
    /// # Errors
    ///
    /// Fails on a stale policy version, an invalid config, unsafe or colliding
    /// destinations, malformed hashes, inconsistent entries, a bundled import with
    /// no provider, or a signature change without consent.
    pub fn validate(&self) -> Result<()> {
        let in_plan = |error: Error| error.with_kind(ErrorKind::InvalidPlan);
        if self.policy_version != POLICY_DATA_VERSION {
            return Err(invalid_plan(format!(
                "policy data changed (saved version {}, current version {}); re-run libferry plan",
                self.policy_version, POLICY_DATA_VERSION
            )));
        }
        self.config.validate().map_err(in_plan)?;
        if self.target != self.config.target || self.output_root != self.config.output {
            return Err(invalid_plan(
                "plan target/output disagree with effective configuration",
            ));
        }
        let mut destinations = BTreeSet::new();
        for file in &self.files {
            require_absolute(&file.source, "planned source").map_err(in_plan)?;
            validate_relative_path(&file.destination, false).map_err(in_plan)?;
            if file.sha256.len() != 64
                || !file
                    .sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(invalid_plan(format!(
                    "invalid SHA-256 for {}",
                    file.source.display()
                )));
            }
            let key = self.target.destination_key(&file.destination);
            if !destinations.insert(key) {
                return Err(Error::of(
                    ErrorKind::Conflict,
                    format!("conflicting destination {}", file.destination),
                ));
            }
            if (file.kind == FileKind::Data) != (file.role == FileRole::Data)
                || (file.kind == FileKind::Data
                    && (!file.imports.is_empty() || file.edits != Edits::default() || file.sign))
            {
                return Err(invalid_plan(format!(
                    "invalid data/native plan entry {}",
                    file.destination
                )));
            }
            if file.sign && self.target.format() != BinaryFormat::MachO {
                return Err(invalid_plan(format!(
                    "signing only applies to Mach-O: {}",
                    file.destination
                )));
            }
            if let Some(slice) = file.edits.select_slice
                && (self.target.format() != BinaryFormat::MachO
                    || slice != self.target.architecture())
            {
                return Err(invalid_plan(format!(
                    "invalid selected slice for {}",
                    file.destination
                )));
            }
            if (file.edits.remove_pe_signature || file.edits.pe_backend.is_some())
                && self.target.format() != BinaryFormat::Pe
            {
                return Err(invalid_plan(format!(
                    "PE-only edit for {}",
                    file.destination
                )));
            }
            if file.replaces_macho_signature
                && (!file.sign
                    || self.target.format() != BinaryFormat::MachO
                    || !self.config.allow_macho_signature_loss)
            {
                return Err(invalid_plan(format!(
                    "Mach-O signature replacement lacks consent: {}",
                    file.destination
                )));
            }
            if file.edits.remove_pe_signature && !self.config.allow_pe_signature_loss {
                return Err(invalid_plan(format!(
                    "PE signature removal lacks consent: {}",
                    file.destination
                )));
            }
        }
        for destination in &destinations {
            for (index, _) in destination.match_indices('/') {
                if destinations.contains(&destination[..index]) {
                    return Err(Error::of(
                        ErrorKind::Conflict,
                        format!(
                            "file/directory destination conflict: {} and {destination}",
                            &destination[..index]
                        ),
                    ));
                }
            }
        }
        for file in &self.files {
            for import in &file.imports {
                match &import.resolution {
                    DependencyResolution::Bundled { destination } => {
                        validate_relative_path(destination, false).map_err(in_plan)?;
                        if !self
                            .files
                            .iter()
                            .any(|f| f.destination == *destination && f.kind == FileKind::Native)
                        {
                            return Err(invalid_plan(format!(
                                "bundle dependency {destination} has no planned native file"
                            )));
                        }
                    }
                    DependencyResolution::MissingWeak { .. }
                        if self.target.format() != BinaryFormat::MachO
                            || import.kind != ImportKind::Weak =>
                    {
                        return Err(invalid_plan(format!(
                            "required dependency {} cannot be missing",
                            import.name
                        )));
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }

    fn sort(&mut self) {
        self.files.sort_by(|a, b| a.destination.cmp(&b.destination));
        for file in &mut self.files {
            file.imports.sort();
            file.edits.imports.sort();
            file.edits.version_dependencies.sort();
        }
        self.warnings.sort();
    }
}

/// Whether a diagnostic is fatal. It is or it is not, so matches can be exhaustive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Reported, but does not make a check fail.
    Warning,
    /// Makes the operation or check fail.
    Error,
}

/// A warning or error with the context needed to act on it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct Diagnostic {
    /// Warning or error.
    pub severity: Severity,
    /// Human-readable description.
    pub message: String,
    /// Target being processed, if known.
    pub target: Option<Target>,
    /// File concerned, if any. Errors from staged files in `apply` use bundle-relative paths.
    pub binary: Option<PathBuf>,
    /// Dependency name concerned, if any.
    pub dependency: Option<String>,
    /// Paths searched for a missing dependency.
    pub attempted_paths: Vec<PathBuf>,
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)?;
        if let Some(target) = self.target {
            write!(f, " (target: {target})")?;
        }
        if let Some(binary) = &self.binary {
            write!(f, " (binary: {})", binary.display())?;
        }
        if let Some(dependency) = &self.dependency {
            write!(f, " (dependency: {dependency})")?;
        }
        for path in &self.attempted_paths {
            write!(f, " (tried: {})", path.display())?;
        }
        Ok(())
    }
}

/// Result of [`check`](crate::check()). It serializes as `{ success, findings }`.
///
/// ```
/// use libferry::{CheckReport, Error, model::Severity};
///
/// let mut warning = Error::new("optional library missing").into_diagnostic();
/// warning.severity = Severity::Warning;
/// assert!(CheckReport::new(vec![warning]).success());
/// let error = Error::new("broken").into_diagnostic();
/// assert!(!CheckReport::new(vec![error]).success());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CheckReport {
    /// Warnings and errors found in the bundle.
    pub findings: Vec<Diagnostic>,
}

impl CheckReport {
    /// Wraps a list of findings.
    pub fn new(findings: Vec<Diagnostic>) -> Self {
        Self { findings }
    }

    /// True when no finding has [`Severity::Error`]. Warnings are allowed.
    pub fn success(&self) -> bool {
        self.findings.iter().all(|f| f.severity != Severity::Error)
    }
}

// Keep the JSON report contract while deriving success from the findings.
impl Serialize for CheckReport {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut report = serializer.serialize_struct("CheckReport", 2)?;
        report.serialize_field("success", &self.success())?;
        report.serialize_field("findings", &self.findings)?;
        report.end()
    }
}

/// The reason for an [`Error`], for callers that handle failures differently.
///
/// ```
/// use libferry::{ErrorKind, Target};
///
/// let error = "linux-musl-x64".parse::<Target>().unwrap_err();
/// assert_eq!(error.kind(), ErrorKind::InvalidConfig);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The configuration, a preset or a target name is invalid, or the settings do
    /// not fit the inputs.
    InvalidConfig,
    /// The plan cannot be read, contradicts itself or its sources, or was made with
    /// other policy data. Plan again.
    InvalidPlan,
    /// The output or plan file already exists, overlaps the inputs or cannot be used.
    InvalidOutput,
    /// An input is damaged, does not match the target or uses a feature that is not
    /// supported.
    UnsupportedInput,
    /// A required library was not found. See [`Diagnostic::dependency`] and
    /// [`Diagnostic::attempted_paths`].
    MissingDependency,
    /// Two files compete for one library name or destination.
    Conflict,
    /// The system library policy forbids a file, or a binary needs a newer glibc than
    /// the policy allows.
    PolicyViolation,
    /// An input changed or disappeared while planning, or since the plan was made.
    ///
    /// A library that disappears before it is looked for is a
    /// [`MissingDependency`](Self::MissingDependency), because nothing shows that it was
    /// there. A seed or extra that is missing from the start is [`Io`](Self::Io).
    ChangedInput,
    /// A file cannot be changed or signed as needed, or the result did not pass its
    /// verification.
    UnsupportedEdit,
    /// An edit would remove or replace a signature, and the configuration does not
    /// allow it.
    ConsentRequired,
    /// The finished bundle did not pass its final check, so it was not published.
    VerificationFailed,
    /// Reading or writing a file failed. See [`Error::io_kind`].
    Io,
    /// Any other failure, such as an error made with [`Error::new`].
    Other,
}

/// A failure with its reason and the context needed to act on it.
///
/// [`Error::kind`] tells failures apart. The text and [`Error::diagnostic`] describe
/// them for people. If an I/O error caused the failure,
/// [`source`](std::error::Error::source) returns it. The message already includes its
/// text, so print only the message.
///
/// Two errors are equal if their kinds, I/O error kinds and diagnostics are.
#[derive(Debug, Clone)]
pub struct Error {
    kind: ErrorKind,
    /// Shared, because it cannot be cloned.
    source: Option<Arc<io::Error>>,
    /// Boxed to keep results small.
    pub(crate) diagnostic: Box<Diagnostic>,
}

impl Error {
    /// Creates an error of kind [`ErrorKind::Other`] with only a message.
    pub fn new(message: impl Into<String>) -> Self {
        Self::of(ErrorKind::Other, message)
    }

    pub(crate) fn of(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            source: None,
            diagnostic: Box::new(Diagnostic {
                severity: Severity::Error,
                message: message.into(),
                target: None,
                binary: None,
                dependency: None,
                attempted_paths: Vec::new(),
            }),
        }
    }

    /// The message must include the text of the I/O error.
    pub(crate) fn io(message: impl Into<String>, error: io::Error) -> Self {
        Self {
            source: Some(Arc::new(error)),
            ..Self::of(ErrorKind::Io, message)
        }
    }

    pub(crate) fn with_kind(self, kind: ErrorKind) -> Self {
        Self { kind, ..self }
    }

    /// Sets the reason unless the place that found the problem already did.
    pub(crate) fn or_kind(self, kind: ErrorKind) -> Self {
        if self.kind == ErrorKind::Other {
            self.with_kind(kind)
        } else {
            self
        }
    }

    /// Takes the reason from an error whose text is part of this message.
    pub(crate) fn because_of(self, cause: &Self) -> Self {
        Self {
            kind: cause.kind,
            source: cause.source.clone(),
            ..self
        }
    }

    /// The reason for the failure.
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// The kind of the I/O error behind the failure, if there was one.
    ///
    /// It can be set for other kinds than [`ErrorKind::Io`]. For example, a source that
    /// was deleted after planning is [`ErrorKind::ChangedInput`] with
    /// [`NotFound`](std::io::ErrorKind::NotFound).
    pub fn io_kind(&self) -> Option<io::ErrorKind> {
        self.source.as_ref().map(|error| error.kind())
    }

    /// The message and the files, target and dependency concerned.
    pub fn diagnostic(&self) -> &Diagnostic {
        &self.diagnostic
    }

    /// Like [`Error::diagnostic`], for keeping or changing it.
    pub fn into_diagnostic(self) -> Diagnostic {
        *self.diagnostic
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.diagnostic.fmt(f)
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.as_deref().map(|error| error as _)
    }
}

impl PartialEq for Error {
    fn eq(&self, other: &Self) -> bool {
        self.kind == other.kind
            && self.io_kind() == other.io_kind()
            && self.diagnostic == other.diagnostic
    }
}

impl Eq for Error {}

/// Result with the library's [`Error`].
pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn invalid_config(message: impl Into<String>) -> Error {
    Error::of(ErrorKind::InvalidConfig, message)
}

pub(crate) fn invalid_plan(message: impl Into<String>) -> Error {
    Error::of(ErrorKind::InvalidPlan, message)
}

pub(crate) fn require_absolute(path: &Path, description: &str) -> Result<()> {
    if !path.is_absolute() {
        return Err(invalid_config(format!(
            "{description} must be an absolute host path: {}",
            path.display()
        )));
    }
    Ok(())
}

/// Require a portable relative output path. Only layout directories may be ".".
///
/// The path uses `/` separators. Empty, `.` and `..` components are rejected, as
/// are control characters, `\ : < > | ? * "`, a trailing dot or space, and
/// Windows device names. With `allow_root`, the whole path may be `.`.
///
/// # Errors
///
/// Fails when the path breaks any of these rules.
///
/// ```
/// use libferry::model::validate_relative_path;
///
/// assert!(validate_relative_path("usr/lib", false).is_ok());
/// assert!(validate_relative_path(".", true).is_ok());
/// assert!(validate_relative_path("../lib", false).is_err());
/// assert!(validate_relative_path("/usr/lib", false).is_err());
/// ```
pub fn validate_relative_path(path: &str, allow_root: bool) -> Result<()> {
    if allow_root && path == "." {
        return Ok(());
    }
    if !path.split('/').all(safe_component) {
        return Err(invalid_config(format!(
            "unsafe relative destination {path:?}"
        )));
    }
    Ok(())
}

pub(crate) fn safe_component(part: &str) -> bool {
    if part.is_empty()
        || part == "."
        || part == ".."
        || part.ends_with(['.', ' '])
        || part
            .chars()
            .any(|c| c.is_control() || "\\/:<>|?*\"".contains(c))
    {
        return false;
    }
    // Windows device names remain reserved even with an extension.
    let stem = part
        .split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase();
    !matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        && !(stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && matches!(stem.as_bytes()[3], b'1'..=b'9'))
}

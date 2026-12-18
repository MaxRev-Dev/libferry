//! Backend-neutral target, metadata, diagnostics and saved-plan types.

use std::{
    collections::BTreeSet,
    fmt,
    path::{Path, PathBuf},
    str::FromStr,
};

use serde::{Deserialize, Serialize};

use crate::config::Config;

pub const SCHEMA_VERSION: u32 = 1;

/// The independently versioned TOML and JSON v1 schemas.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct SchemaVersion;

impl TryFrom<u32> for SchemaVersion {
    type Error = Error;

    fn try_from(version: u32) -> Result<Self> {
        if version == SCHEMA_VERSION {
            Ok(Self)
        } else {
            Err(Error::new(format!(
                "unsupported schema version {version}; expected {SCHEMA_VERSION}"
            )))
        }
    }
}

impl From<SchemaVersion> for u32 {
    fn from(_: SchemaVersion) -> Self {
        SCHEMA_VERSION
    }
}

/// A canonical supported target, independent of the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Target {
    #[serde(rename = "linux-x64")]
    LinuxX64,
    #[serde(rename = "linux-arm64")]
    LinuxArm64,
    #[serde(rename = "osx-x64")]
    OsxX64,
    #[serde(rename = "osx-arm64")]
    OsxArm64,
    #[serde(rename = "win-x64")]
    WinX64,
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

    pub fn os(self) -> TargetOs {
        match self {
            Self::LinuxX64 | Self::LinuxArm64 => TargetOs::Linux,
            Self::OsxX64 | Self::OsxArm64 => TargetOs::Macos,
            Self::WinX64 => TargetOs::Windows,
        }
    }

    pub fn architecture(self) -> Architecture {
        match self {
            Self::LinuxX64 | Self::OsxX64 | Self::WinX64 => Architecture::X64,
            Self::LinuxArm64 | Self::OsxArm64 => Architecture::Arm64,
        }
    }

    pub fn abi(self) -> Abi {
        match self.os() {
            TargetOs::Linux => Abi::Gnu,
            TargetOs::Macos => Abi::Darwin,
            TargetOs::Windows => Abi::Windows,
        }
    }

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
            _ => Err(Error::new(format!("unsupported target {rid:?}"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetOs {
    Linux,
    Macos,
    Windows,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Architecture {
    X64,
    Arm64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Abi {
    Gnu,
    Darwin,
    Windows,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryFormat {
    Elf,
    MachO,
    Pe,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileRole {
    Library,
    Executable,
    Plugin,
    Data,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    Native,
    Data,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportKind {
    Normal,
    Delay,
    Forward,
    Weak,
    ReExport,
    Upward,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Import {
    pub name: String,
    pub kind: ImportKind,
    pub symbols: Vec<String>,
    pub version_requirements: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureState {
    NotApplicable,
    Absent,
    Present,
    Valid,
    Invalid,
}

/// Metadata for one selected architecture, without LIEF types.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BinaryMetadata {
    pub format: BinaryFormat,
    pub architecture: Architecture,
    pub abi: Abi,
    /// Library or executable, from the selected binary's header.
    pub role: FileRole,
    pub fat_input: bool,
    pub imports: Vec<Import>,
    /// Imported symbols that cannot be attributed to a particular dependency
    /// (for example, ELF undefined dynamic symbols).
    pub imported_symbols: Vec<String>,
    pub self_identity: Option<String>,
    /// ELF DT_RPATH or Mach-O LC_RPATH.
    pub rpath: Vec<String>,
    /// ELF DT_RUNPATH, distinguishing absence from an empty entry.
    pub runpath: Option<Vec<String>>,
    pub signature: SignatureState,
    /// Verification diagnostic when a Mach-O signature is invalid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_error: Option<String>,
}

impl BinaryMetadata {
    pub(crate) fn requires_signing(&self, edits: &Edits) -> bool {
        self.format == BinaryFormat::MachO
            && (edits != &Edits::default() || self.signature != SignatureState::Valid)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedImport {
    pub name: String,
    pub kind: ImportKind,
    pub resolution: DependencyResolution,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DependencyResolution {
    Bundled { destination: String },
    System { rule: String },
    MissingWeak { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportRename {
    pub old_name: String,
    pub new_name: String,
    pub kind: ImportKind,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VersionDependencyChange {
    pub old_name: String,
    pub new_name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeEditBackend {
    InPlace,
    AppendedSection,
    SectionPadding,
    LiefRebuild,
}

/// Recorded binary edits. None means the original identity or paths remain
/// unchanged; an empty replacement path list means remove existing paths.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Edits {
    pub imports: Vec<ImportRename>,
    pub self_identity: Option<String>,
    pub lookup_paths: Option<Vec<String>>,
    pub version_dependencies: Vec<VersionDependencyChange>,
    pub select_slice: Option<Architecture>,
    pub remove_pe_signature: bool,
    pub pe_backend: Option<PeEditBackend>,
    /// Why longer PE names required a fallback from the in-place editor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pe_fallback_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedFile {
    pub source: PathBuf,
    pub sha256: String,
    /// Portable slash-separated path relative to the output root.
    pub destination: String,
    pub kind: FileKind,
    pub role: FileRole,
    pub imports: Vec<ResolvedImport>,
    pub edits: Edits,
    pub sign: bool,
    #[serde(default)]
    pub replaces_macho_signature: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub schema_version: SchemaVersion,
    #[serde(default)]
    pub policy_version: u32,
    pub target: Target,
    pub output_root: PathBuf,
    pub config: Config,
    pub files: Vec<PlannedFile>,
    pub warnings: Vec<Diagnostic>,
}

// Increment whenever reviewed policy data changes.
const POLICY_DATA_VERSION: u32 = 3;

impl Plan {
    pub fn new(config: Config, files: Vec<PlannedFile>, warnings: Vec<Diagnostic>) -> Result<Self> {
        let mut plan = Self {
            schema_version: SchemaVersion,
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
    pub fn to_json(&self) -> Result<String> {
        self.validate()?;
        let mut plan = self.clone();
        plan.sort();
        serde_json::to_string_pretty(&plan).map_err(|e| Error::new(format!("serialize plan: {e}")))
    }

    /// Parse strict schema v1 and reject malformed structural decisions.
    pub fn from_json(json: &str) -> Result<Self> {
        let mut plan: Self =
            serde_json::from_str(json).map_err(|e| Error::new(format!("parse plan: {e}")))?;
        plan.validate()?;
        plan.sort();
        Ok(plan)
    }

    pub fn validate(&self) -> Result<()> {
        if self.policy_version != POLICY_DATA_VERSION {
            return Err(Error::new(format!(
                "policy data changed (saved version {}, current version {}); re-run libferry plan",
                self.policy_version, POLICY_DATA_VERSION
            )));
        }
        self.config.validate()?;
        if self.target != self.config.target || self.output_root != self.config.output {
            return Err(Error::new(
                "plan target/output disagree with effective configuration",
            ));
        }
        let mut destinations = BTreeSet::new();
        for file in &self.files {
            require_absolute(&file.source, "planned source")?;
            validate_relative_path(&file.destination, false)?;
            if file.sha256.len() != 64
                || !file
                    .sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(Error::new(format!(
                    "invalid SHA-256 for {}",
                    file.source.display()
                )));
            }
            let key = self.target.destination_key(&file.destination);
            if !destinations.insert(key) {
                return Err(Error::new(format!(
                    "conflicting destination {}",
                    file.destination
                )));
            }
            if (file.kind == FileKind::Data) != (file.role == FileRole::Data)
                || (file.kind == FileKind::Data
                    && (!file.imports.is_empty() || file.edits != Edits::default() || file.sign))
            {
                return Err(Error::new(format!(
                    "invalid data/native plan entry {}",
                    file.destination
                )));
            }
            if file.sign && self.target.format() != BinaryFormat::MachO {
                return Err(Error::new(format!(
                    "signing only applies to Mach-O: {}",
                    file.destination
                )));
            }
            if let Some(slice) = file.edits.select_slice
                && (self.target.format() != BinaryFormat::MachO
                    || slice != self.target.architecture())
            {
                return Err(Error::new(format!(
                    "invalid selected slice for {}",
                    file.destination
                )));
            }
            if (file.edits.remove_pe_signature || file.edits.pe_backend.is_some())
                && self.target.format() != BinaryFormat::Pe
            {
                return Err(Error::new(format!("PE-only edit for {}", file.destination)));
            }
            if file.replaces_macho_signature
                && (!file.sign
                    || self.target.format() != BinaryFormat::MachO
                    || !self.config.allow_macho_signature_loss)
            {
                return Err(Error::new(format!(
                    "Mach-O signature replacement lacks consent: {}",
                    file.destination
                )));
            }
            if file.edits.remove_pe_signature && !self.config.allow_pe_signature_loss {
                return Err(Error::new(format!(
                    "PE signature removal lacks consent: {}",
                    file.destination
                )));
            }
        }
        for destination in &destinations {
            for (index, _) in destination.match_indices('/') {
                if destinations.contains(&destination[..index]) {
                    return Err(Error::new(format!(
                        "file/directory destination conflict: {} and {destination}",
                        &destination[..index]
                    )));
                }
            }
        }
        for file in &self.files {
            for import in &file.imports {
                match &import.resolution {
                    DependencyResolution::Bundled { destination } => {
                        validate_relative_path(destination, false)?;
                        if !self
                            .files
                            .iter()
                            .any(|f| f.destination == *destination && f.kind == FileKind::Native)
                        {
                            return Err(Error::new(format!(
                                "bundle dependency {destination} has no planned native file"
                            )));
                        }
                    }
                    DependencyResolution::MissingWeak { .. }
                        if self.target.format() != BinaryFormat::MachO
                            || import.kind != ImportKind::Weak =>
                    {
                        return Err(Error::new(format!(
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Warning,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Diagnostic {
    pub severity: Severity,
    pub message: String,
    pub target: Option<Target>,
    pub binary: Option<PathBuf>,
    pub dependency: Option<String>,
    pub attempted_paths: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckReport {
    pub findings: Vec<Diagnostic>,
}

impl CheckReport {
    pub fn new(findings: Vec<Diagnostic>) -> Self {
        Self { findings }
    }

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

/// Actionable structured failure; no backend-specific error types leak.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Error(pub Diagnostic);

impl Error {
    pub fn new(message: impl Into<String>) -> Self {
        Self(Diagnostic {
            severity: Severity::Error,
            message: message.into(),
            target: None,
            binary: None,
            dependency: None,
            attempted_paths: Vec::new(),
        })
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.message)?;
        if let Some(target) = self.0.target {
            write!(f, " (target: {target})")?;
        }
        if let Some(binary) = &self.0.binary {
            write!(f, " (binary: {})", binary.display())?;
        }
        if let Some(dependency) = &self.0.dependency {
            write!(f, " (dependency: {dependency})")?;
        }
        for path in &self.0.attempted_paths {
            write!(f, " (tried: {})", path.display())?;
        }
        Ok(())
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn require_absolute(path: &Path, description: &str) -> Result<()> {
    if !path.is_absolute() {
        return Err(Error::new(format!(
            "{description} must be an absolute host path: {}",
            path.display()
        )));
    }
    Ok(())
}

/// Require a portable relative output path. Only layout directories may be ".".
pub fn validate_relative_path(path: &str, allow_root: bool) -> Result<()> {
    if allow_root && path == "." {
        return Ok(());
    }
    if !path.split('/').all(safe_component) {
        return Err(Error::new(format!("unsafe relative destination {path:?}")));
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

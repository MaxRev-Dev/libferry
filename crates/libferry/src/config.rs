//! Strict v1 TOML configuration, literal presets and target path mappings.

mod policy;
mod preset;

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::model::{
    Error, ErrorKind, FileRole, Result, Target, TargetOs, format_version, invalid_config,
    require_absolute, safe_component, validate_relative_path,
};

pub use policy::{Policy, PolicyMatch, PolicyPatch, PolicyRule};
pub(crate) use policy::{linux_interpreter, vc_runtime};
pub use preset::{Preset, PresetTarget};

use policy::{linux_policy, policy_rules, target_glob};

/// An entry binary whose dependencies are bundled.
///
/// Make one with [`Seed::new`] and set the optional fields if needed.
///
/// ```
/// use libferry::{config::Seed, model::FileRole};
///
/// let mut seed = Seed::new("build/libfoo.so");
/// seed.role = Some(FileRole::Plugin);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct Seed {
    /// Host path of the binary. Absolute once merged.
    pub path: PathBuf,
    /// Role override. `None` uses the binary header. The only override allowed is a library as a plugin.
    pub role: Option<FileRole>,
    /// Bundle-relative file path. `None` puts the file name in the layout directory for its role.
    pub destination: Option<String>,
}

impl Seed {
    /// Takes the role from the binary and the destination from the layout.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            role: None,
            destination: None,
        }
    }
}

/// Kind of an explicitly listed extra file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ExtraKind {
    /// Copied unchanged. Must not be a native binary.
    Data,
    /// A native library. Its dependencies are bundled too.
    Plugin,
}

/// A file or data directory that dependency discovery would not find.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct Extra {
    /// Host path. Absolute once merged. A data source may be a non-empty directory without symlinks.
    pub source: PathBuf,
    /// Data or plugin.
    pub kind: ExtraKind,
    /// Bundle-relative path of the file, or of the directory for a data directory.
    pub destination: String,
}

impl Extra {
    /// Copies `source` to `destination` in the bundle.
    pub fn new(
        source: impl Into<PathBuf>,
        kind: ExtraKind,
        destination: impl Into<String>,
    ) -> Self {
        Self {
            source: source.into(),
            kind,
            destination: destination.into(),
        }
    }
}

/// Expand data directories into the same file entries used for ordinary extras.
pub(crate) fn expand_extras(extras: &[Extra]) -> Result<Vec<Extra>> {
    fn visit(root: &Path, dir: &Path, destination: &str, out: &mut Vec<Extra>) -> Result<()> {
        let entries = std::fs::read_dir(dir)
            .map_err(|e| crate::plan::io_error("read data directory", dir, e))?;
        for entry in entries {
            let entry = entry.map_err(|e| crate::plan::io_error("read data directory", dir, e))?;
            let path = entry.path();
            let kind = entry
                .file_type()
                .map_err(|e| crate::plan::io_error("inspect data extra", &path, e))?;
            if kind.is_symlink() {
                return Err(Error::of(
                    ErrorKind::UnsupportedInput,
                    format!("data directory contains a symlink: {}", path.display()),
                ));
            }
            if kind.is_dir() {
                visit(root, &path, destination, out)?;
            } else if kind.is_file() {
                let relative = path.strip_prefix(root).map_err(|_| {
                    Error::of(ErrorKind::UnsupportedInput, "invalid data extra path")
                })?;
                let parts = relative
                    .components()
                    .map(|part| {
                        part.as_os_str().to_str().ok_or_else(|| {
                            Error::of(ErrorKind::UnsupportedInput, "data extra path is not UTF-8")
                        })
                    })
                    .collect::<Result<Vec<_>>>()?;
                let dest = format!("{destination}/{}", parts.join("/"));
                validate_relative_path(&dest, false)?;
                out.push(Extra {
                    source: path,
                    kind: ExtraKind::Data,
                    destination: dest,
                });
            } else {
                return Err(Error::of(
                    ErrorKind::UnsupportedInput,
                    format!(
                        "data directory contains a non-regular file: {}",
                        path.display()
                    ),
                ));
            }
        }
        Ok(())
    }
    let mut result = Vec::new();
    for extra in extras {
        let metadata = std::fs::metadata(&extra.source)
            .map_err(|e| crate::plan::io_error("inspect extra source", &extra.source, e))?;
        if extra.kind == ExtraKind::Data && metadata.is_dir() {
            let start = result.len();
            visit(
                &extra.source,
                &extra.source,
                &extra.destination,
                &mut result,
            )?;
            if start == result.len() {
                return Err(Error::of(
                    ErrorKind::UnsupportedInput,
                    format!("data directory is empty: {}", extra.source.display()),
                ));
            }
        } else {
            result.push(extra.clone());
        }
    }
    result.sort_by(|a, b| a.destination.cmp(&b.destination));
    Ok(result)
}

/// Maps absolute paths stored in binaries to host directories.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct PathMapping {
    /// Absolute path on the target, such as `/opt/sdk` or `C:\\sdk`. Matches whole components.
    pub target_prefix: String,
    /// Absolute host directory that stands for the prefix.
    pub host_root: PathBuf,
}

impl PathMapping {
    /// Reads paths below `target_prefix` from `host_root`.
    pub fn new(target_prefix: impl Into<String>, host_root: impl Into<PathBuf>) -> Self {
        Self {
            target_prefix: target_prefix.into(),
            host_root: host_root.into(),
        }
    }
}

/// How internal libraries are renamed to avoid name collisions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum RenameMode {
    /// Keep names. This is the default.
    #[default]
    None,
    /// Add [`Rename::suffix`] before the extension and ABI version.
    Suffix,
    /// Add `-` and the first 16 hex characters of the source file's SHA-256.
    Hash,
}

/// Renaming rules for internal libraries.
///
/// Seeds, plugins and executables are not renamed. On PE, Visual C++ runtime and
/// signed libraries are not renamed either.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct Rename {
    /// Renaming method.
    pub mode: RenameMode,
    /// Required in suffix mode and not allowed otherwise. Starts with `-`, for example `-vendor`.
    pub suffix: Option<String>,
    /// Basename globs (`*`, `?`) that are never renamed. Case-insensitive for Windows.
    pub keep: Vec<String>,
}

/// Partial [`Rename`]. A `None` field keeps the earlier value.
///
/// Like [`ConfigPatch`], it is written with `..Default::default()`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenamePatch {
    /// Replaces the mode. A mode other than suffix also clears an inherited suffix.
    pub mode: Option<RenameMode>,
    /// Replaces the suffix.
    pub suffix: Option<String>,
    /// Replaces the whole keep list.
    pub keep: Option<Vec<String>>,
}

impl Rename {
    fn apply(&mut self, patch: RenamePatch) {
        if let Some(value) = patch.mode {
            self.mode = value;
            if value != RenameMode::Suffix && patch.suffix.is_none() {
                self.suffix = None;
            }
        }
        if let Some(value) = patch.suffix {
            self.suffix = Some(value);
        }
        if let Some(value) = patch.keep {
            self.keep = value;
        }
    }

    pub(crate) fn keeps(&self, target: Target, name: &str) -> bool {
        self.keep
            .iter()
            .any(|pattern| target_glob(target, pattern, name))
    }
}

/// How bundled Mach-O libraries refer to each other.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum MachoIdentityStyle {
    /// `@loader_path/...` names. This is the default.
    #[default]
    LoaderRelative,
    /// `@rpath/name` with `@loader_path` entries in `LC_RPATH`.
    Rpath,
}

/// Bundle directories per file role.
///
/// Paths are relative to the output root and use `/`. `.` means the root. For
/// Windows targets the library, executable and plugin directories must be the same.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct Layout {
    /// Directory for libraries.
    pub library_dir: String,
    /// Directory for executables.
    pub executable_dir: String,
    /// Directory for plugins.
    pub plugin_dir: String,
    /// Data directory of the layout. Extras give their own full destination.
    pub data_dir: String,
    /// Mach-O reference style. Defaults to loader-relative.
    #[serde(default)]
    pub macho_identity_style: MachoIdentityStyle,
}

/// Partial [`Layout`]. A `None` field keeps the earlier value.
///
/// Like [`ConfigPatch`], it is written with `..Default::default()`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LayoutPatch {
    /// Replaces [`Layout::library_dir`].
    pub library_dir: Option<String>,
    /// Replaces [`Layout::executable_dir`].
    pub executable_dir: Option<String>,
    /// Replaces [`Layout::plugin_dir`].
    pub plugin_dir: Option<String>,
    /// Replaces [`Layout::data_dir`].
    pub data_dir: Option<String>,
    /// Replaces [`Layout::macho_identity_style`].
    pub macho_identity_style: Option<MachoIdentityStyle>,
}

impl Layout {
    fn apply(&mut self, patch: LayoutPatch) {
        if let Some(value) = patch.library_dir {
            self.library_dir = value;
        }
        if let Some(value) = patch.executable_dir {
            self.executable_dir = value;
        }
        if let Some(value) = patch.plugin_dir {
            self.plugin_dir = value;
        }
        if let Some(value) = patch.data_dir {
            self.data_dir = value;
        }
        if let Some(value) = patch.macho_identity_style {
            self.macho_identity_style = value;
        }
    }
}

format_version! {
    /// The `schema_version` of configuration files. Only version 1 exists.
    ConfigVersion = 1, invalid_config
}

/// Explicit config-file or CLI fields. Absence means keep the previous value.
/// The schema version is mandatory when parsing a TOML file.
///
/// Set the fields you need and end with `..Default::default()`, also if you set all
/// of them. New settings add fields to the patches in any release.
///
/// ```
/// use libferry::config::{ConfigPatch, RenameMode, RenamePatch, Seed};
///
/// let patch = ConfigPatch {
///     seeds: Some(vec![Seed::new("build/libapp.so")]),
///     rename: Some(RenamePatch {
///         mode: Some(RenameMode::Hash),
///         ..Default::default()
///     }),
///     ..Default::default()
/// };
/// assert_eq!(patch.output, None);
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigPatch {
    /// Must be 1.
    pub schema_version: ConfigVersion,
    /// Target platform. Required after merging.
    pub target: Option<Target>,
    /// Directory to create, or to check. Required after merging.
    pub output: Option<PathBuf>,
    /// Entry binaries.
    pub seeds: Option<Vec<Seed>>,
    /// Directories of target libraries, searched in order.
    pub search_roots: Option<Vec<PathBuf>>,
    /// Directories of Visual C++ redistributables. Used for PE.
    pub redist_roots: Option<Vec<PathBuf>>,
    /// Mappings for absolute target paths.
    pub path_mappings: Option<Vec<PathMapping>>,
    /// Executable used to expand `@executable_path`. It takes precedence over executables among the seeds.
    pub executable_context: Option<PathBuf>,
    /// System-library policy changes.
    pub policy: Option<PolicyPatch>,
    /// Renaming changes.
    pub rename: Option<RenamePatch>,
    /// Layout changes.
    pub layout: Option<LayoutPatch>,
    /// Consent to remove PE signatures when editing. Defaults to false.
    pub allow_pe_signature_loss: Option<bool>,
    /// Consent to replace non-ad-hoc Mach-O signatures or entitlements. Defaults to false.
    pub allow_macho_signature_loss: Option<bool>,
    /// Leave executables without a library search path. Defaults to false.
    pub omit_executable_search_path: Option<bool>,
    /// Extra plugins and data.
    pub extras: Option<Vec<Extra>>,
}

impl ConfigPatch {
    /// Parse a config file with paths relative to its absolute parent directory.
    ///
    /// Relative host paths are joined to `base`. Destinations are not changed.
    ///
    /// # Errors
    ///
    /// Fails on bad TOML, unknown fields, a missing or unsupported `schema_version`,
    /// a relative `base` or an empty host path.
    ///
    /// ```
    /// use libferry::config::ConfigPatch;
    ///
    /// let base = std::env::temp_dir();
    /// let patch = ConfigPatch::from_toml(
    ///     "schema_version = 1\ntarget = 'linux-x64'\noutput = 'bundle'",
    ///     &base,
    /// )?;
    /// assert_eq!(patch.output, Some(base.join("bundle")));
    /// assert!(ConfigPatch::from_toml("target = 'linux-x64'", &base).is_err());
    /// # Ok::<(), libferry::Error>(())
    /// ```
    pub fn from_toml(text: &str, base: &Path) -> Result<Self> {
        let mut patch: Self =
            toml::from_str(text).map_err(|e| invalid_config(format!("parse config: {e}")))?;
        patch.resolve_paths(base)?;
        Ok(patch)
    }

    fn resolve_paths(&mut self, base: &Path) -> Result<()> {
        require_absolute(base, "config base directory")?;
        fn resolve(path: &mut PathBuf, base: &Path) -> Result<()> {
            if path.as_os_str().is_empty() {
                return Err(invalid_config("empty host path in configuration"));
            }
            if !path.is_absolute() {
                *path = base.join(&*path);
            }
            require_absolute(path, "configured path")
        }
        for path in [&mut self.output, &mut self.executable_context]
            .into_iter()
            .flatten()
        {
            resolve(path, base)?;
        }
        for roots in [&mut self.search_roots, &mut self.redist_roots]
            .into_iter()
            .flatten()
        {
            for path in roots {
                resolve(path, base)?;
            }
        }
        for seed in self.seeds.iter_mut().flatten() {
            resolve(&mut seed.path, base)?;
        }
        for extra in self.extras.iter_mut().flatten() {
            resolve(&mut extra.source, base)?;
        }
        for mapping in self.path_mappings.iter_mut().flatten() {
            resolve(&mut mapping.host_root, base)?;
        }
        Ok(())
    }
}

/// Fully resolved configuration recorded in a saved plan. No ambient loader
/// search paths, CLI values or host architecture defaults are consulted.
///
/// Make one with [`Config::merge`]. The fields can be changed afterwards.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct Config {
    /// Target platform.
    pub target: Target,
    /// Absolute host directory. `plan` requires it to be absent and `check` reads it.
    pub output: PathBuf,
    /// Entry binaries, as absolute host paths.
    pub seeds: Vec<Seed>,
    /// Absolute host directories of target libraries, searched in order.
    pub search_roots: Vec<PathBuf>,
    /// Absolute host directories of Visual C++ redistributables. Used for PE.
    pub redist_roots: Vec<PathBuf>,
    /// Mappings for absolute target paths.
    pub path_mappings: Vec<PathMapping>,
    /// Absolute host path of the executable that `@executable_path` refers to.
    pub executable_context: Option<PathBuf>,
    /// Effective system-library policy.
    pub policy: Policy,
    /// Renaming rules.
    pub rename: Rename,
    /// Bundle directories.
    pub layout: Layout,
    /// Consent to remove PE signatures when editing.
    pub allow_pe_signature_loss: bool,
    /// Consent to replace non-ad-hoc Mach-O signatures or entitlements.
    #[serde(default)]
    pub allow_macho_signature_loss: bool,
    /// Leave executables without a library search path: no `DT_RUNPATH` or `DT_RPATH` on
    /// Linux and no `LC_RPATH` on macOS, not even one from the input. Whoever starts them
    /// must then supply [`Layout::library_dir`]. Libraries keep their search path. No effect
    /// on Windows, whose files have none. Saved only when set, so that older versions can
    /// read plans that do not use it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub omit_executable_search_path: bool,
    /// Extra plugins and data.
    pub extras: Vec<Extra>,
}

impl Config {
    /// Whether files with this role must have no library search path.
    pub(crate) fn omits_search_path(&self, role: FileRole) -> bool {
        self.omit_executable_search_path && role == FileRole::Executable
    }

    /// Merge preset, file fields (parsed with `ConfigPatch::from_toml`) and
    /// CLI fields, resolving CLI host paths relative to the explicit cwd.
    ///
    /// Later sources win: preset, then `file`, then `cli`. Lists replace earlier
    /// lists. Policy, rename and layout merge field by field. Policy rules are then
    /// built from the selected IDs.
    ///
    /// # Errors
    ///
    /// Fails when the target or output is missing, the preset lacks the target,
    /// `cwd` is relative, a policy ID is unsupported or [`Config::validate`] fails.
    pub fn merge(
        preset: &Preset,
        file: Option<ConfigPatch>,
        mut cli: ConfigPatch,
        cwd: &Path,
    ) -> Result<Self> {
        cli.resolve_paths(cwd)?;
        let file = file.unwrap_or_default();
        let target = cli
            .target
            .or(file.target)
            .ok_or_else(|| invalid_config("target is required"))?;
        let selected = preset
            .targets
            .get(&target)
            .ok_or_else(|| invalid_config(format!("preset does not support {target}")))?;
        let mut policy = Policy::default();
        if target.os() == TargetOs::Linux {
            policy.glibc_floor = linux_policy()?.glibc_floor;
        }
        policy.apply(selected.policy.clone());
        let mut rename = Rename::default();
        rename.apply(preset.rename.clone());
        let mut layout = selected.layout.clone();
        for patch in [file.policy, cli.policy].into_iter().flatten() {
            policy.apply(patch);
        }
        for patch in [file.rename, cli.rename].into_iter().flatten() {
            rename.apply(patch);
        }
        for patch in [file.layout, cli.layout].into_iter().flatten() {
            layout.apply(patch);
        }
        policy.rules = policy_rules(target, &policy.ids)?;
        let config = Self {
            target,
            output: cli
                .output
                .or(file.output)
                .ok_or_else(|| invalid_config("output is required"))?,
            seeds: cli.seeds.or(file.seeds).unwrap_or_default(),
            search_roots: cli.search_roots.or(file.search_roots).unwrap_or_default(),
            redist_roots: cli.redist_roots.or(file.redist_roots).unwrap_or_default(),
            path_mappings: cli.path_mappings.or(file.path_mappings).unwrap_or_default(),
            executable_context: cli.executable_context.or(file.executable_context),
            policy,
            rename,
            layout,
            allow_pe_signature_loss: cli
                .allow_pe_signature_loss
                .or(file.allow_pe_signature_loss)
                .unwrap_or(false),
            allow_macho_signature_loss: cli
                .allow_macho_signature_loss
                .or(file.allow_macho_signature_loss)
                .unwrap_or(false),
            omit_executable_search_path: cli
                .omit_executable_search_path
                .or(file.omit_executable_search_path)
                .unwrap_or(false),
            extras: cli.extras.or(file.extras).unwrap_or_default(),
        };
        config.validate()?;
        Ok(config)
    }

    /// Validate structural configuration without inspecting or modifying files.
    ///
    /// # Errors
    ///
    /// Fails on relative host paths, unsafe destinations or layout directories, bad
    /// rename settings or globs, policy rules that differ from the built-in ones for
    /// the selected IDs, a bad glibc floor or bad path mappings.
    pub fn validate(&self) -> Result<()> {
        require_absolute(&self.output, "output")?;
        for root in self.search_roots.iter().chain(&self.redist_roots) {
            require_absolute(root, "search/redist root")?;
        }
        if let Some(path) = &self.executable_context {
            require_absolute(path, "executable context")?;
        }
        for seed in &self.seeds {
            require_absolute(&seed.path, "seed path")?;
            if seed.role == Some(FileRole::Data) {
                return Err(invalid_config("data files must use an extra, not a seed"));
            }
            if let Some(destination) = &seed.destination {
                validate_relative_path(destination, false)?;
            }
        }
        let mut extra_destinations = BTreeSet::new();
        for extra in &self.extras {
            require_absolute(&extra.source, "extra source")?;
            validate_relative_path(&extra.destination, false)?;
            let key = self.target.destination_key(&extra.destination);
            if !extra_destinations.insert(key) {
                return Err(invalid_config(format!(
                    "conflicting extra destination {}",
                    extra.destination
                )));
            }
        }
        for path in [
            &self.layout.library_dir,
            &self.layout.executable_dir,
            &self.layout.plugin_dir,
            &self.layout.data_dir,
        ] {
            validate_relative_path(path, true)?;
        }
        if self.target.os() == TargetOs::Windows
            && (self.layout.library_dir != self.layout.executable_dir
                || self.layout.library_dir != self.layout.plugin_dir)
        {
            return Err(invalid_config(
                "PE executable, library and plugin directories must be flat",
            ));
        }
        if self.rename.mode != RenameMode::Suffix && self.rename.suffix.is_some() {
            return Err(invalid_config("rename suffix requires suffix mode"));
        }
        if self.rename.mode == RenameMode::Suffix
            && !self
                .rename
                .suffix
                .as_deref()
                .is_some_and(|s| s.len() > 1 && s.starts_with('-') && safe_component(s))
        {
            return Err(invalid_config(
                "suffix rename requires a filesystem-safe hyphenated suffix",
            ));
        }
        for glob in self
            .rename
            .keep
            .iter()
            .chain(&self.policy.include)
            .chain(&self.policy.exclude)
        {
            if glob.is_empty() || glob.chars().any(|c| c.is_control() || "/\\:".contains(c)) {
                return Err(invalid_config(format!(
                    "expected a basename glob, not {glob:?}"
                )));
            }
        }
        let normalize_name =
            |s: &str| crate::model::case_key(s, self.target.os() == TargetOs::Windows);
        let excluded: BTreeSet<_> = self
            .policy
            .exclude
            .iter()
            .map(|s| normalize_name(s))
            .collect();
        for include in &self.policy.include {
            if excluded.contains(&normalize_name(include)) {
                return Err(invalid_config(format!(
                    "conflicting policy include/exclude {include:?}"
                )));
            }
        }
        if self.policy.rules != policy_rules(self.target, &self.policy.ids)? {
            return Err(invalid_config(
                "effective system policy does not match the reviewed policy rules",
            ));
        }
        let floor = self.policy.glibc_floor.split_once('.');
        if !floor.is_some_and(|(a, b)| a.parse::<u32>().is_ok() && b.parse::<u32>().is_ok()) {
            return Err(invalid_config(format!(
                "invalid glibc floor {:?}",
                self.policy.glibc_floor
            )));
        }
        let mut prefixes = BTreeSet::new();
        for mapping in &self.path_mappings {
            require_absolute(&mapping.host_root, "mapped host root")?;
            let prefix = normalize_absolute_target(&mapping.target_prefix, self.target)?;
            if !prefixes.insert(normalize_name(&prefix)) {
                return Err(invalid_config(format!(
                    "duplicate mapped target prefix {:?}",
                    mapping.target_prefix
                )));
            }
        }
        Ok(())
    }

    /// Map a target absolute path using the most specific component-boundary
    /// match. No match means no mapping; never fall back to a host path.
    ///
    /// Returns a host path, which need not exist. Matching ignores case for Windows.
    ///
    /// # Errors
    ///
    /// Fails with [`ErrorKind::InvalidConfig`] when a mapping prefix is invalid, and
    /// with [`ErrorKind::UnsupportedInput`] when a matching path has unsafe components.
    ///
    /// ```
    /// use libferry::{Config, Target, config::{ConfigPatch, PathMapping, Preset}};
    ///
    /// let host = std::env::temp_dir();
    /// let cli = ConfigPatch {
    ///     target: Some(Target::LinuxX64),
    ///     output: Some("bundle".into()),
    ///     path_mappings: Some(vec![PathMapping::new("/opt/sdk", &host)]),
    ///     ..Default::default()
    /// };
    /// let config = Config::merge(&Preset::flat()?, None, cli, &host)?;
    /// assert_eq!(config.map_target_path("/opt/sdk/lib")?, Some(host.join("lib")));
    /// assert_eq!(config.map_target_path("/opt/sdk-other/lib")?, None);
    /// # Ok::<(), libferry::Error>(())
    /// ```
    pub fn map_target_path(&self, path: &str) -> Result<Option<PathBuf>> {
        let windows = self.target.os() == TargetOs::Windows;
        // Compare target components before validating the path: build-only
        // lookup paths outside all mappings are never used.
        let path = if windows {
            path.replace('\\', "/")
        } else {
            path.to_owned()
        };
        let path_parts: Vec<_> = path.split('/').filter(|p| !p.is_empty()).collect();
        let mut best: Option<(usize, PathBuf)> = None;
        for mapping in &self.path_mappings {
            let prefix = normalize_absolute_target(&mapping.target_prefix, self.target)?;
            // Compare corresponding components instead of matching an arbitrary
            // string prefix (e.g. /sdk must not match /sdk-other).
            let prefix_parts: Vec<_> = prefix.split('/').filter(|p| !p.is_empty()).collect();
            if (windows && prefix.starts_with("//") != path.starts_with("//"))
                || prefix_parts.len() > path_parts.len()
                || !prefix_parts.iter().zip(&path_parts).all(|(a, b)| {
                    crate::model::case_key(a, windows) == crate::model::case_key(b, windows)
                })
            {
                continue;
            }
            normalize_absolute_target(&path, self.target)
                .map_err(|e| e.with_kind(ErrorKind::UnsupportedInput))?;
            if best
                .as_ref()
                .is_none_or(|(len, _)| prefix_parts.len() > *len)
            {
                let mut resolved = mapping.host_root.clone();
                for part in &path_parts[prefix_parts.len()..] {
                    resolved.push(part);
                }
                best = Some((prefix_parts.len(), resolved));
            }
        }
        Ok(best.map(|(_, path)| path))
    }
}

fn normalize_absolute_target(path: &str, target: Target) -> Result<String> {
    let windows = target.os() == TargetOs::Windows;
    let normalized = if windows {
        path.replace('\\', "/")
    } else {
        path.to_owned()
    };
    let body = if windows {
        if let Some(unc) = normalized.strip_prefix("//") {
            // UNC requires at least server and share; device namespaces are not
            // ordinary absolute target paths.
            if unc.split('/').filter(|p| !p.is_empty()).count() < 2 {
                return Err(invalid_config(format!("invalid UNC target path {path:?}")));
            }
            unc
        } else if normalized.as_bytes().get(1..3) == Some(b":/")
            && normalized.as_bytes()[0].is_ascii_alphabetic()
        {
            &normalized[3..]
        } else {
            return Err(invalid_config(format!(
                "expected Windows absolute target path, got {path:?}"
            )));
        }
    } else {
        normalized
            .strip_prefix('/')
            .ok_or_else(|| invalid_config(format!("expected absolute target path, got {path:?}")))?
    };
    let body = body.trim_end_matches('/');
    if !body.is_empty() && !body.split('/').all(safe_component) {
        return Err(invalid_config(format!("invalid target path {path:?}")));
    }
    Ok(normalized.trim_end_matches('/').to_owned())
}

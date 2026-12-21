//! Strict v1 TOML configuration, literal presets and target path mappings.

mod policy;
mod preset;

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::model::{
    Error, FileRole, Result, SchemaVersion, Target, require_absolute, safe_component,
    validate_relative_path,
};

pub use policy::{Policy, PolicyMatch, PolicyPatch, PolicyRule};
pub(crate) use policy::{linux_interpreter, vc_runtime};
pub use preset::{Preset, PresetTarget};

use policy::{linux_policy, policy_rules, target_glob};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Seed {
    pub path: PathBuf,
    pub role: Option<FileRole>,
    pub destination: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtraKind {
    Data,
    Plugin,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Extra {
    pub source: PathBuf,
    pub kind: ExtraKind,
    pub destination: String,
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
                return Err(Error::new(format!(
                    "data directory contains a symlink: {}",
                    path.display()
                )));
            }
            if kind.is_dir() {
                visit(root, &path, destination, out)?;
            } else if kind.is_file() {
                let relative = path
                    .strip_prefix(root)
                    .map_err(|_| Error::new("invalid data extra path"))?;
                let parts = relative
                    .components()
                    .map(|part| {
                        part.as_os_str()
                            .to_str()
                            .ok_or_else(|| Error::new("data extra path is not UTF-8"))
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
                return Err(Error::new(format!(
                    "data directory contains a non-regular file: {}",
                    path.display()
                )));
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
                return Err(Error::new(format!(
                    "data directory is empty: {}",
                    extra.source.display()
                )));
            }
        } else {
            result.push(extra.clone());
        }
    }
    result.sort_by(|a, b| a.destination.cmp(&b.destination));
    Ok(result)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathMapping {
    pub target_prefix: String,
    pub host_root: PathBuf,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RenameMode {
    #[default]
    None,
    Suffix,
    Hash,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rename {
    pub mode: RenameMode,
    pub suffix: Option<String>,
    pub keep: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenamePatch {
    pub mode: Option<RenameMode>,
    pub suffix: Option<String>,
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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MachoIdentityStyle {
    #[default]
    LoaderRelative,
    Rpath,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Layout {
    pub library_dir: String,
    pub executable_dir: String,
    pub plugin_dir: String,
    pub data_dir: String,
    #[serde(default)]
    pub macho_identity_style: MachoIdentityStyle,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LayoutPatch {
    pub library_dir: Option<String>,
    pub executable_dir: Option<String>,
    pub plugin_dir: Option<String>,
    pub data_dir: Option<String>,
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

/// Explicit config-file or CLI fields. Absence means keep the previous value.
/// The schema version is mandatory when parsing a TOML file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigPatch {
    pub schema_version: SchemaVersion,
    pub target: Option<Target>,
    pub output: Option<PathBuf>,
    pub seeds: Option<Vec<Seed>>,
    pub search_roots: Option<Vec<PathBuf>>,
    pub redist_roots: Option<Vec<PathBuf>>,
    pub path_mappings: Option<Vec<PathMapping>>,
    pub executable_context: Option<PathBuf>,
    pub policy: Option<PolicyPatch>,
    pub rename: Option<RenamePatch>,
    pub layout: Option<LayoutPatch>,
    pub allow_pe_signature_loss: Option<bool>,
    pub allow_macho_signature_loss: Option<bool>,
    pub extras: Option<Vec<Extra>>,
}

impl ConfigPatch {
    /// Parse a config file with paths relative to its absolute parent directory.
    pub fn from_toml(text: &str, base: &Path) -> Result<Self> {
        let mut patch: Self =
            toml::from_str(text).map_err(|e| Error::new(format!("parse config: {e}")))?;
        patch.resolve_paths(base)?;
        Ok(patch)
    }

    fn resolve_paths(&mut self, base: &Path) -> Result<()> {
        require_absolute(base, "config base directory")?;
        fn resolve(path: &mut PathBuf, base: &Path) -> Result<()> {
            if path.as_os_str().is_empty() {
                return Err(Error::new("empty host path in configuration"));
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub target: Target,
    pub output: PathBuf,
    pub seeds: Vec<Seed>,
    pub search_roots: Vec<PathBuf>,
    pub redist_roots: Vec<PathBuf>,
    pub path_mappings: Vec<PathMapping>,
    pub executable_context: Option<PathBuf>,
    pub policy: Policy,
    pub rename: Rename,
    pub layout: Layout,
    pub allow_pe_signature_loss: bool,
    #[serde(default)]
    pub allow_macho_signature_loss: bool,
    pub extras: Vec<Extra>,
}

impl Config {
    /// Merge preset, file fields (parsed with `ConfigPatch::from_toml`) and
    /// CLI fields, resolving CLI host paths relative to the explicit cwd.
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
            .ok_or_else(|| Error::new("target is required"))?;
        let selected = preset
            .targets
            .get(&target)
            .ok_or_else(|| Error::new(format!("preset does not support {target}")))?;
        let mut policy = Policy::default();
        if target.os() == crate::model::TargetOs::Linux {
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
                .ok_or_else(|| Error::new("output is required"))?,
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
            extras: cli.extras.or(file.extras).unwrap_or_default(),
        };
        config.validate()?;
        Ok(config)
    }

    /// Validate structural configuration without inspecting or modifying files.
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
                return Err(Error::new("data files must use an extra, not a seed"));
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
                return Err(Error::new(format!(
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
        if self.target == Target::WinX64
            && (self.layout.library_dir != self.layout.executable_dir
                || self.layout.library_dir != self.layout.plugin_dir)
        {
            return Err(Error::new(
                "PE executable, library and plugin directories must be flat",
            ));
        }
        if self.rename.mode != RenameMode::Suffix && self.rename.suffix.is_some() {
            return Err(Error::new("rename suffix requires suffix mode"));
        }
        if self.rename.mode == RenameMode::Suffix
            && !self
                .rename
                .suffix
                .as_deref()
                .is_some_and(|s| s.len() > 1 && s.starts_with('-') && safe_component(s))
        {
            return Err(Error::new(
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
                return Err(Error::new(format!(
                    "expected a basename glob, not {glob:?}"
                )));
            }
        }
        let normalize_name = |s: &str| crate::model::case_key(s, self.target == Target::WinX64);
        let excluded: BTreeSet<_> = self
            .policy
            .exclude
            .iter()
            .map(|s| normalize_name(s))
            .collect();
        for include in &self.policy.include {
            if excluded.contains(&normalize_name(include)) {
                return Err(Error::new(format!(
                    "conflicting policy include/exclude {include:?}"
                )));
            }
        }
        if self.policy.rules != policy_rules(self.target, &self.policy.ids)? {
            return Err(Error::new(
                "effective system policy does not match the reviewed policy rules",
            ));
        }
        let floor = self.policy.glibc_floor.split_once('.');
        if !floor.is_some_and(|(a, b)| a.parse::<u32>().is_ok() && b.parse::<u32>().is_ok()) {
            return Err(Error::new(format!(
                "invalid glibc floor {:?}",
                self.policy.glibc_floor
            )));
        }
        let mut prefixes = BTreeSet::new();
        for mapping in &self.path_mappings {
            require_absolute(&mapping.host_root, "mapped host root")?;
            let prefix = normalize_absolute_target(&mapping.target_prefix, self.target)?;
            if !prefixes.insert(normalize_name(&prefix)) {
                return Err(Error::new(format!(
                    "duplicate mapped target prefix {:?}",
                    mapping.target_prefix
                )));
            }
        }
        Ok(())
    }

    /// Map a target absolute path using the most specific component-boundary
    /// match. No match means no mapping; never fall back to a host path.
    pub fn map_target_path(&self, path: &str) -> Result<Option<PathBuf>> {
        let windows = self.target == Target::WinX64;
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
            normalize_absolute_target(&path, self.target)?;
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
    let windows = target == Target::WinX64;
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
                return Err(Error::new(format!("invalid UNC target path {path:?}")));
            }
            unc
        } else if normalized.as_bytes().get(1..3) == Some(b":/")
            && normalized.as_bytes()[0].is_ascii_alphabetic()
        {
            &normalized[3..]
        } else {
            return Err(Error::new(format!(
                "expected Windows absolute target path, got {path:?}"
            )));
        }
    } else {
        normalized
            .strip_prefix('/')
            .ok_or_else(|| Error::new(format!("expected absolute target path, got {path:?}")))?
    };
    let body = body.trim_end_matches('/');
    if !body.is_empty() && !body.split('/').all(safe_component) {
        return Err(Error::new(format!("invalid target path {path:?}")));
    }
    Ok(normalized.trim_end_matches('/').to_owned())
}

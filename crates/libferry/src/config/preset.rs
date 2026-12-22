//! Shipped and custom packaging presets.

use std::collections::BTreeMap;

use serde::Deserialize;

use super::{Layout, PolicyPatch, RenamePatch};
use crate::model::{Result, SchemaVersion, Target, invalid_config};

/// Settings of a preset for one target.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct PresetTarget {
    /// Bundle directories. All four are required.
    pub layout: Layout,
    /// Policy settings for this target.
    #[serde(default)]
    pub policy: PolicyPatch,
}

/// A preset's literal layouts and policy selections, keyed by allowed RID.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct Preset {
    /// Must be 1.
    pub schema_version: SchemaVersion,
    /// Renaming defaults for all targets.
    #[serde(default)]
    pub rename: RenamePatch,
    /// Supported targets and their settings.
    pub targets: BTreeMap<Target, PresetTarget>,
}

impl Preset {
    /// # Errors
    ///
    /// Fails on bad TOML, unknown fields or a missing or unsupported
    /// `schema_version`.
    ///
    /// ```
    /// use libferry::{Target, config::Preset};
    ///
    /// let preset = Preset::from_toml(
    ///     r#"
    ///     schema_version = 1
    ///     [targets.linux-x64.layout]
    ///     library_dir = "lib"
    ///     executable_dir = "bin"
    ///     plugin_dir = "lib"
    ///     data_dir = "share"
    ///     "#,
    /// )?;
    /// assert!(preset.targets.contains_key(&Target::LinuxX64));
    /// # Ok::<(), libferry::Error>(())
    /// ```
    pub fn from_toml(text: &str) -> Result<Self> {
        toml::from_str(text).map_err(|e| invalid_config(format!("parse preset: {e}")))
    }

    /// The shipped `flat` preset: every file in the output root, no renaming.
    ///
    /// # Errors
    ///
    /// Fails only if the embedded preset data is invalid.
    pub fn flat() -> Result<Self> {
        Self::from_toml(include_str!("../../data/presets/flat.toml"))
    }

    /// Load shipped preset data, or return None for a custom preset name/path.
    ///
    /// Names are `flat`, `nuget`, `jni`, `macos-app` and `appdir`.
    ///
    /// # Errors
    ///
    /// Fails only if the embedded preset data is invalid.
    ///
    /// ```
    /// use libferry::config::Preset;
    ///
    /// assert!(Preset::builtin("jni")?.is_some());
    /// assert!(Preset::builtin("my-preset.toml")?.is_none());
    /// # Ok::<(), libferry::Error>(())
    /// ```
    pub fn builtin(name: &str) -> Result<Option<Self>> {
        let text = match name {
            "flat" => return Self::flat().map(Some),
            "nuget" => include_str!("../../data/presets/nuget.toml"),
            "jni" => include_str!("../../data/presets/jni.toml"),
            "macos-app" => include_str!("../../data/presets/macos-app.toml"),
            "appdir" => include_str!("../../data/presets/appdir.toml"),
            _ => return Ok(None),
        };
        Self::from_toml(text).map(Some)
    }
}

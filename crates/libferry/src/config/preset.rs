//! Shipped and custom packaging presets.

use std::collections::BTreeMap;

use serde::Deserialize;

use super::{Layout, PolicyPatch, RenamePatch};
use crate::model::{Error, Result, SchemaVersion, Target};

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PresetTarget {
    pub layout: Layout,
    #[serde(default)]
    pub policy: PolicyPatch,
}

/// A preset's literal layouts and policy selections, keyed by allowed RID.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Preset {
    pub schema_version: SchemaVersion,
    #[serde(default)]
    pub rename: RenamePatch,
    pub targets: BTreeMap<Target, PresetTarget>,
}

impl Preset {
    pub fn from_toml(text: &str) -> Result<Self> {
        toml::from_str(text).map_err(|e| Error::new(format!("parse preset: {e}")))
    }

    pub fn flat() -> Result<Self> {
        Self::from_toml(include_str!("../../data/presets/flat.toml"))
    }

    /// Load shipped preset data, or return None for a custom preset name/path.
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

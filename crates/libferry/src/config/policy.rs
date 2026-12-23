//! System-library policy rules, basename globs and ELF version floors.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::ConfigVersion;
use super::normalize_absolute_target;
use crate::model::{Error, ErrorKind, Result, Target, invalid_config};

/// A saved effective system exclusion rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct PolicyRule {
    /// Policy ID and pattern, as `ID:PATTERN`.
    pub id: String,
    /// What the rule matches.
    pub matcher: PolicyMatch,
    /// A hard rule cannot be overridden by [`Policy::include`].
    pub hard: bool,
}

/// Test applied to a dependency name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum PolicyMatch {
    /// Glob (`*`, `?`) on the file name. Case-insensitive for Windows.
    Basename(String),
    /// Prefix of the full dependency name, such as `/usr/lib/`.
    PathPrefix(String),
}

/// Decides which dependencies the target system provides.
///
/// The default has no IDs or rules and a glibc floor of 2.35.
/// [`Config::merge`](super::Config::merge) builds the rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct Policy {
    /// Selected policies: `linux-gnu` and `appimage-overlay` for Linux, `macos` or `windows`. Mandatory exclusions apply even when empty.
    pub ids: Vec<String>,
    /// Basename globs to bundle despite a soft rule.
    pub include: Vec<String>,
    /// Additional basename globs to leave to the system.
    pub exclude: Vec<String>,
    /// Newest glibc version the bundle may require, as `MAJOR.MINOR`.
    pub glibc_floor: String,
    /// Effective rules. Validation requires them to match `ids`.
    pub rules: Vec<PolicyRule>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            ids: Vec::new(),
            include: Vec::new(),
            exclude: Vec::new(),
            glibc_floor: "2.35".into(),
            rules: Vec::new(),
        }
    }
}

/// Partial [`Policy`]. A `None` field keeps the earlier value; lists replace.
///
/// Like [`ConfigPatch`](super::ConfigPatch), it is written with `..Default::default()`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyPatch {
    /// Replaces the selected policy IDs.
    pub ids: Option<Vec<String>>,
    /// Replaces the include globs.
    pub include: Option<Vec<String>>,
    /// Replaces the exclude globs.
    pub exclude: Option<Vec<String>>,
    /// Replaces the glibc floor.
    pub glibc_floor: Option<String>,
}

impl Policy {
    pub(super) fn apply(&mut self, patch: PolicyPatch) {
        if let Some(value) = patch.ids {
            self.ids = value;
        }
        if let Some(value) = patch.include {
            self.include = value;
        }
        if let Some(value) = patch.exclude {
            self.exclude = value;
        }
        if let Some(value) = patch.glibc_floor {
            self.glibc_floor = value;
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LinuxPolicyData {
    schema_version: ConfigVersion,
    id: String,
    pub(super) glibc_floor: String,
    glibcxx_floor: String,
    cxxabi_floor: String,
    hard: Vec<String>,
    soft: Vec<String>,
    targets: BTreeMap<Target, LinuxTargetPolicy>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LinuxTargetPolicy {
    interpreter: String,
    glibc_versions: Vec<String>,
}

pub(super) fn linux_policy() -> Result<LinuxPolicyData> {
    let data: LinuxPolicyData = toml::from_str(include_str!("../../data/policies/linux-gnu.toml"))
        .map_err(|e| invalid_config(format!("parse linux policy: {e}")))?;
    let _ = data.schema_version;
    for (name, floor) in [
        ("glibcxx", &data.glibcxx_floor),
        ("cxxabi", &data.cxxabi_floor),
    ] {
        let parts: Vec<_> = floor.split('.').collect();
        if !(2..=3).contains(&parts.len()) || parts.iter().any(|p| p.parse::<u32>().is_err()) {
            return Err(invalid_config(format!("invalid reviewed {name} floor")));
        }
    }
    Ok(data)
}

pub(crate) fn linux_interpreter(target: Target) -> Result<String> {
    linux_policy()?
        .targets
        .remove(&target)
        .map(|t| t.interpreter)
        .ok_or_else(|| invalid_config(format!("no ELF policy for {target}")))
}

fn linux_rules(ids: &[String]) -> Result<Vec<PolicyRule>> {
    let data = linux_policy()?;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Overlay {
        schema_version: ConfigVersion,
        id: String,
        soft: Vec<String>,
    }
    let overlay: Overlay =
        toml::from_str(include_str!("../../data/policies/appimage-overlay.toml"))
            .map_err(|e| invalid_config(format!("parse AppImage policy: {e}")))?;
    let _ = overlay.schema_version;
    if ids.iter().any(|id| *id != data.id && *id != overlay.id) {
        return Err(invalid_config(format!(
            "unsupported Linux policy IDs {ids:?}"
        )));
    }
    // Even an empty selection cannot disable glibc exclusion.
    Ok(data
        .hard
        .into_iter()
        .map(|name| (name, true))
        .chain(
            data.soft
                .into_iter()
                .filter(|_| ids.contains(&data.id))
                .map(|name| (name, false)),
        )
        .map(|(name, hard)| PolicyRule {
            id: format!("{}:{name}", data.id),
            matcher: PolicyMatch::Basename(name),
            hard,
        })
        .chain(
            overlay
                .soft
                .into_iter()
                .filter(|_| ids.contains(&overlay.id))
                .map(|name| PolicyRule {
                    id: format!("{}:{name}", overlay.id),
                    matcher: PolicyMatch::Basename(name),
                    hard: false,
                }),
        )
        .collect())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ForeignPolicyData {
    schema_version: ConfigVersion,
    id: String,
    hard: Vec<String>,
    soft: Vec<String>,
    #[serde(default)]
    path_prefixes: Vec<String>,
    keep: Vec<String>,
}

fn foreign_policy(target: Target) -> Result<ForeignPolicyData> {
    let text = match target.os() {
        crate::model::TargetOs::Windows => match target.architecture() {
            crate::model::Architecture::X64 => include_str!("../../data/policies/windows.toml"),
            crate::model::Architecture::Arm64 => {
                include_str!("../../data/policies/windows-arm64.toml")
            }
        },
        crate::model::TargetOs::Macos => include_str!("../../data/policies/macos.toml"),
        _ => return Err(invalid_config("not a foreign policy")),
    };
    let rules: ForeignPolicyData =
        toml::from_str(text).map_err(|e| invalid_config(format!("parse system policy: {e}")))?;
    let _ = rules.schema_version;
    Ok(rules)
}

pub(super) fn policy_rules(target: Target, ids: &[String]) -> Result<Vec<PolicyRule>> {
    if target.os() == crate::model::TargetOs::Linux {
        return linux_rules(ids);
    }
    let data = foreign_policy(target)?;
    if ids.iter().any(|id| *id != data.id) {
        return Err(invalid_config(format!(
            "unsupported system policy IDs {ids:?}"
        )));
    }
    let enabled = ids.contains(&data.id);
    Ok(data
        .hard
        .into_iter()
        .map(|n| (PolicyMatch::Basename(n), true))
        .chain(
            data.soft
                .into_iter()
                .filter(|_| enabled)
                .map(|n| (PolicyMatch::Basename(n), false)),
        )
        .chain(
            data.path_prefixes
                .into_iter()
                .filter(|_| enabled)
                .map(|n| (PolicyMatch::PathPrefix(n), false)),
        )
        .map(|(matcher, hard)| {
            let name = match &matcher {
                PolicyMatch::Basename(n) | PolicyMatch::PathPrefix(n) => n,
            };
            PolicyRule {
                id: format!("{}:{name}", data.id),
                matcher,
                hard,
            }
        })
        .collect())
}

/// Whether the name is a Visual C++ runtime DLL. The patterns are the same for
/// every Windows target.
pub(crate) fn vc_runtime(name: &str) -> Result<bool> {
    static KEEP: std::sync::OnceLock<Result<Vec<String>>> = std::sync::OnceLock::new();
    let patterns = KEEP.get_or_init(|| foreign_policy(Target::WinX64).map(|p| p.keep));
    Ok(patterns
        .as_ref()
        .map_err(Clone::clone)?
        .iter()
        .any(|pattern| target_glob(Target::WinX64, pattern, name)))
}

pub(super) fn target_glob(target: Target, pattern: &str, name: &str) -> bool {
    let windows = target.os() == crate::model::TargetOs::Windows;
    if !pattern.contains(['*', '?']) {
        return if windows {
            pattern.eq_ignore_ascii_case(name)
        } else {
            pattern == name
        };
    }
    if windows {
        glob_matches(&pattern.to_ascii_lowercase(), &name.to_ascii_lowercase())
    } else {
        glob_matches(pattern, name)
    }
}

/// Simple basename globs: '*' matches zero or more characters and '?' one.
fn glob_matches(pattern: &str, name: &str) -> bool {
    let pattern: Vec<_> = pattern.chars().collect();
    let name: Vec<_> = name.chars().collect();
    let (mut p, mut n, mut star, mut retry) = (0, 0, None, 0);
    while n < name.len() {
        if p < pattern.len() && (pattern[p] == '?' || pattern[p] == name[n]) {
            p += 1;
            n += 1;
        } else if pattern.get(p) == Some(&'*') {
            star = Some(p);
            p += 1;
            retry = n;
        } else if let Some(index) = star {
            p = index + 1;
            retry += 1;
            n = retry;
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|c| *c == '*')
}

impl Policy {
    pub(crate) fn excluded(&self, target: Target, name: &str) -> Result<Option<String>> {
        if target.os() == crate::model::TargetOs::Macos && name.starts_with('/') {
            normalize_absolute_target(name, target)
                .map_err(|e| e.with_kind(ErrorKind::UnsupportedInput))?;
        }
        let basename = name.rsplit('/').next().unwrap_or(name);
        let matched = |rule: &&PolicyRule| match &rule.matcher {
            PolicyMatch::Basename(pattern) => target_glob(target, pattern, basename),
            PolicyMatch::PathPrefix(prefix) => name.starts_with(prefix),
        };
        let include = self
            .include
            .iter()
            .any(|p| target_glob(target, p, basename));
        let exclude = self
            .exclude
            .iter()
            .find(|p| target_glob(target, p, basename));
        if include && exclude.is_some() {
            return Err(invalid_config(format!(
                "conflicting policy include/exclude for {basename}"
            )));
        }
        if let Some(rule) = self.rules.iter().filter(matched).find(|r| r.hard) {
            return Ok(Some(rule.id.clone()));
        }
        if include {
            return Ok(None);
        }
        if let Some(pattern) = exclude {
            return Ok(Some(format!("user-exclude:{pattern}")));
        }
        Ok(self.rules.iter().find(matched).map(|r| r.id.clone()))
    }

    pub(crate) fn check_versions(
        &self,
        metadata: &crate::backend::BinaryMetadata,
    ) -> Result<Vec<crate::model::Diagnostic>> {
        if metadata.format != crate::model::BinaryFormat::Elf {
            return Ok(Vec::new());
        }
        let version = |s: &str| -> Option<Vec<u32>> {
            let mut parts: Vec<u32> = s
                .split('.')
                .map(str::parse)
                .collect::<std::result::Result<_, _>>()
                .ok()?;
            if !(2..=3).contains(&parts.len()) {
                return None;
            }
            parts.resize(3, 0);
            Some(parts)
        };
        let floor =
            version(&self.glibc_floor).ok_or_else(|| invalid_config("invalid glibc floor"))?;
        let data = linux_policy()?;
        let reviewed_floor = version(&data.glibc_floor)
            .ok_or_else(|| invalid_config("invalid reviewed glibc floor"))?;
        let target = match metadata.architecture {
            crate::model::Architecture::X64 => Target::LinuxX64,
            crate::model::Architecture::Arm64 => Target::LinuxArm64,
        };
        let reviewed = &data
            .targets
            .get(&target)
            .ok_or_else(|| invalid_config("missing target glibc policy"))?
            .glibc_versions;
        let mut warnings = Vec::new();
        for import in &metadata.imports {
            for requirement in &import.version_requirements {
                for (prefix, floor) in [
                    ("GLIBCXX_", &data.glibcxx_floor),
                    ("CXXABI_", &data.cxxabi_floor),
                ] {
                    if let Some(required) = requirement.strip_prefix(prefix)
                        && version(required).is_some_and(|v| version(floor).is_some_and(|f| v > f))
                    {
                        let mut warning =
                            Error::new(format!("{requirement} exceeds {prefix} floor {floor}"))
                                .into_diagnostic();
                        warning.severity = crate::model::Severity::Warning;
                        warning.dependency = Some(import.name.clone());
                        warnings.push(warning);
                    }
                }
                if let Some(required) = requirement.strip_prefix("GLIBC_")
                    && version(required).is_none_or(|v| {
                        v > floor
                            || (v <= reviewed_floor
                                && !reviewed.iter().any(|known| known == required))
                    })
                {
                    let mut err = Error::of(
                        ErrorKind::PolicyViolation,
                        format!(
                            "{requirement} exceeds glibc floor {} or is an unsupported GLIBC version for {target}",
                            self.glibc_floor
                        ),
                    );
                    err.diagnostic.dependency = Some(import.name.clone());
                    return Err(err);
                }
            }
        }
        Ok(warnings)
    }
}

#[cfg(test)]
mod version_tests {
    use super::Policy;
    use crate::{
        backend::{BinaryMetadata, Import, SignatureState},
        model::{Abi, Architecture, BinaryFormat, FileRole, ImportKind, Severity},
    };

    fn metadata(requirement: &str) -> BinaryMetadata {
        BinaryMetadata {
            format: BinaryFormat::Elf,
            architecture: Architecture::X64,
            abi: Abi::Gnu,
            role: FileRole::Library,
            fat_input: false,
            imports: vec![Import {
                name: "libstdc++.so.6".into(),
                kind: ImportKind::Normal,
                symbols: vec![],
                version_requirements: vec![requirement.into()],
            }],
            imported_symbols: vec![],
            self_identity: None,
            rpath: vec![],
            runpath: None,
            signature: SignatureState::NotApplicable,
            signature_error: None,
        }
    }

    #[test]
    fn windows_targets_keep_the_same_runtime_names() {
        use super::{Target, foreign_policy};
        assert_eq!(
            foreign_policy(Target::WinX64).unwrap().keep,
            foreign_policy(Target::WinArm64).unwrap().keep
        );
    }

    #[test]
    fn compiler_runtime_versions_warn_above_floor() {
        let policy = Policy::default();
        for requirement in ["GLIBCXX_3.4.32", "CXXABI_1.3.14"] {
            let warnings = policy.check_versions(&metadata(requirement)).unwrap();
            assert_eq!(warnings.len(), 1);
            assert_eq!(warnings[0].severity, Severity::Warning);
            assert!(warnings[0].message.contains(requirement));
        }
        for requirement in [
            "GLIBCXX_3.4.29",
            "GLIBCXX_3.4.30",
            "CXXABI_1.3.13",
            "GLIBC_2.35",
        ] {
            assert!(
                policy
                    .check_versions(&metadata(requirement))
                    .unwrap()
                    .is_empty()
            );
        }
        assert!(policy.check_versions(&metadata("GLIBC_2.36")).is_err());
    }
}

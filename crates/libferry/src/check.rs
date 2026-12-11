//! Standalone verification: inspect the bundle, not the original input roots.

use crate::{
    CheckReport, Config,
    model::{
        BinaryFormat, Diagnostic, Error, FileRole, ImportKind, Result, Severity, SignatureState,
    },
    plan::{basename, flat_name, io_error, require_flat},
    resolve::{contextual, inspect},
};
use std::{collections::BTreeMap, fs};

/// Verify a flat native directory independently of the saved plan.
pub fn check(config: &Config) -> Result<CheckReport> {
    require_flat(config)?;
    let directory = &config.output;
    let mut findings: Vec<Diagnostic> = Vec::new();
    let entries = fs::read_dir(directory).map_err(|e| io_error("read bundle", directory, e))?;
    let mut members = BTreeMap::new();
    for entry in entries {
        let entry = entry.map_err(|e| io_error("read bundle member", directory, e))?;
        let path = entry.path();
        let result = (|| {
            if !entry
                .file_type()
                .map_err(|e| io_error("inspect bundle member", &path, e))?
                .is_file()
            {
                return Err(Error::new(
                    "flat bundle members must be regular files (no symlinks or directories)",
                ));
            }
            let name = basename(&path)?;
            flat_name(&name)?;
            let metadata = inspect(config, &path)?;
            match metadata.format {
                BinaryFormat::Elf => {
                    if metadata.role == FileRole::Library && metadata.self_identity.is_none() {
                        return Err(Error::new(format!(
                            "ELF library {name:?} is missing its SONAME"
                        )));
                    }
                    if !metadata.rpath.is_empty()
                        || metadata.runpath.as_ref().is_some_and(|paths| {
                            paths.iter().any(|p| p != "$ORIGIN" && p != "${ORIGIN}")
                        })
                    {
                        return Err(Error::new(
                            "bundle requires only origin-relative RUNPATH (no DT_RPATH or build paths)",
                        ));
                    }
                }
                BinaryFormat::Pe => {}
                BinaryFormat::MachO => {
                    if metadata.fat_input || metadata.signature != SignatureState::Valid {
                        return Err(Error::new(
                            "Mach-O bundle requires thin binaries with valid signatures",
                        ));
                    }
                    if metadata.rpath.iter().any(|p| p != "@loader_path") {
                        return Err(Error::new("Mach-O bundle requires relative loader paths"));
                    }
                }
            }
            if let Some(identity) = &metadata.self_identity {
                let matches = match metadata.format {
                    BinaryFormat::Elf => identity == &name,
                    BinaryFormat::Pe => identity.eq_ignore_ascii_case(&name),
                    BinaryFormat::MachO => {
                        identity == &format!("@loader_path/{name}")
                            || identity == &format!("@rpath/{name}")
                    }
                };
                if !matches {
                    return Err(Error::new(format!(
                        "binary identity {identity:?} differs from filename {name:?}"
                    )));
                }
            }
            let key = if metadata.format == BinaryFormat::Pe {
                name.to_ascii_lowercase()
            } else {
                name
            };
            if members.insert(key, (path.clone(), metadata)).is_some() {
                return Err(Error::new("duplicate case-insensitive bundle member"));
            }
            Ok(())
        })();
        if let Err(error) = result {
            findings.push(contextual(error, config, &path, None).0);
        }
    }
    if members.is_empty() {
        findings.push(
            contextual(
                Error::new("empty or malformed native bundle"),
                config,
                directory,
                None,
            )
            .0,
        );
    }
    for (path, metadata) in members.values() {
        for dependency in &metadata.imports {
            let name = &dependency.name;
            let result = (|| {
                if config.policy.excluded(config.target, name)?.is_some() {
                    if metadata.format != BinaryFormat::MachO {
                        flat_name(name)?;
                    }
                    return Ok(());
                }
                let leaf = match metadata.format {
                    BinaryFormat::Elf => {
                        if metadata.runpath.is_none() {
                            return Err(Error::new(
                                "bundled ELF dependency requires origin-relative RUNPATH",
                            ));
                        }
                        name.as_str()
                    }
                    BinaryFormat::Pe => name.as_str(),
                    BinaryFormat::MachO => {
                        if let Some(leaf) = name.strip_prefix("@loader_path/") {
                            leaf
                        } else if let Some(leaf) = name.strip_prefix("@rpath/") {
                            if !metadata.rpath.iter().any(|p| p == "@loader_path") {
                                return Err(Error::new(
                                    "Mach-O @rpath dependency requires @loader_path LC_RPATH",
                                ));
                            }
                            leaf
                        } else {
                            return Err(Error::new("nonrelocatable Mach-O dependency"));
                        }
                    }
                };
                flat_name(leaf)?;
                let key = if metadata.format == BinaryFormat::Pe {
                    leaf.to_ascii_lowercase()
                } else {
                    leaf.to_owned()
                };
                if !members.contains_key(&key) {
                    let mut error = Error::new("required dependency missing from bundle");
                    error.0.attempted_paths.push(directory.join(leaf));
                    if dependency.kind == ImportKind::Weak {
                        error.0.severity = Severity::Warning;
                        error.0.message =
                            "optional weak Mach-O dependency missing from bundle".into();
                    }
                    return Err(error);
                }
                Ok(())
            })();
            if let Err(error) = result {
                findings.push(contextual(error, config, path, Some(name)).0);
            }
        }
    }
    findings.sort();
    Ok(CheckReport::new(findings))
}

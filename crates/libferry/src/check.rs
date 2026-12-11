//! Standalone verification: inspect the bundle, not the original input roots.

use crate::{
    CheckReport, Config,
    model::{Diagnostic, Error, FileRole, Result},
    plan::{basename, flat_name, io_error, require_flat},
    resolve::{contextual, inspect},
};
use std::{collections::BTreeMap, fs};

/// Verify a flat ELF directory independently of the saved plan.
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
            if metadata.role == FileRole::Library && metadata.self_identity.is_none() {
                return Err(Error::new(format!(
                    "ELF library {name:?} is missing its SONAME"
                )));
            }
            if let Some(identity) = &metadata.self_identity
                && identity != &name
            {
                return Err(Error::new(format!(
                    "ELF SONAME {identity:?} differs from filename {name:?}"
                )));
            }
            if !metadata.rpath.is_empty()
                || metadata
                    .runpath
                    .as_ref()
                    .is_some_and(|paths| paths.iter().any(|p| p != "$ORIGIN" && p != "${ORIGIN}"))
            {
                return Err(Error::new(
                    "bundle requires only origin-relative RUNPATH (no DT_RPATH or build paths)",
                ));
            }
            members.insert(name, (path.clone(), metadata));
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
                flat_name(name)?;
                if config.policy.excluded(name)?.is_some() {
                    return Ok(());
                }
                if metadata.runpath.is_none() {
                    return Err(Error::new(
                        "bundled ELF dependency requires origin-relative RUNPATH",
                    ));
                }
                if !members.contains_key(name) {
                    let mut error = Error::new("required ELF dependency missing from bundle");
                    error.0.attempted_paths.push(directory.join(name));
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

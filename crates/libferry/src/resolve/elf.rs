//! Static GNU ELF search order. Paths describe target inputs, not host loader state.

use super::push_unique;
use crate::{
    Config,
    backend::BinaryMetadata,
    model::{Error, ErrorKind, Result},
};
use std::path::{Path, PathBuf};

/// Expand only target-independent $ORIGIN. $LIB and $PLATFORM depend on
/// distribution/hardware details not represented by a RID; refuse to guess.
fn expand(config: &Config, importer: &Path, value: &str) -> Result<Option<PathBuf>> {
    // glibc reads an empty entry, such as one left by a trailing colon, as the
    // current directory. That says nothing about the bundle, so do not search it.
    if value.is_empty() {
        return Ok(None);
    }
    let origin = importer
        .parent()
        .ok_or_else(|| Error::new("ELF importer has no parent"))?;
    for token in ["$ORIGIN", "${ORIGIN}"] {
        if let Some(rest) = value.strip_prefix(token)
            && (rest.is_empty() || rest.starts_with('/'))
            && !rest.contains('$')
        {
            return Ok(Some(origin.join(rest.trim_start_matches('/'))));
        }
    }
    if value.contains('$') || !value.starts_with('/') {
        return Err(Error::new(format!(
            "unsupported ELF lookup path {value:?}; use $ORIGIN or an absolute target path mapping"
        )));
    }
    config.map_target_path(value)
}

pub(super) fn inherited_paths(
    config: &Config,
    importer: &Path,
    metadata: &BinaryMetadata,
    inherited: &[PathBuf],
) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    if metadata.runpath.is_none() {
        for value in &metadata.rpath {
            if let Some(path) = expand(config, importer, value)? {
                push_unique(&mut paths, path);
            }
        }
    }
    for path in inherited {
        push_unique(&mut paths, path.clone());
    }
    Ok(paths)
}

pub(super) fn candidates(
    config: &Config,
    importer: &Path,
    metadata: &BinaryMetadata,
    inherited: &[PathBuf],
    dependency: &str,
) -> Result<Vec<PathBuf>> {
    if dependency.contains('/') || dependency.contains('$') {
        // Direct paths bypass directory searching.
        return Ok(expand(config, importer, dependency)?.into_iter().collect());
    }
    crate::model::validate_relative_path(dependency, false)
        .map_err(|e| e.with_kind(ErrorKind::UnsupportedInput))?;
    let mut paths = Vec::new();
    if let Some(runpath) = &metadata.runpath {
        // An object's own RUNPATH suppresses inherited RPATH for its
        // direct imports. It does not propagate to descendants.
        for value in runpath {
            if let Some(path) = expand(config, importer, value)? {
                push_unique(&mut paths, path);
            }
        }
    } else {
        paths = inherited_paths(config, importer, metadata, inherited)?;
    }
    for root in &config.search_roots {
        push_unique(&mut paths, root.clone());
    }
    Ok(paths.into_iter().map(|dir| dir.join(dependency)).collect())
}

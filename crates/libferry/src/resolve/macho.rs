//! Static dyld lookup: explicit loader/executable context and accumulated rpaths.

use crate::{
    Config,
    model::{BinaryMetadata, Error, Result},
};
use std::path::{Path, PathBuf};

fn relative(base: &Path, tail: &str) -> Result<PathBuf> {
    if tail.is_empty() {
        return Ok(base.to_owned());
    }
    let value = tail
        .strip_prefix('/')
        .ok_or_else(|| Error::new("invalid Mach-O path token"))?;
    if value.contains(['@', '\\']) || value.starts_with('/') {
        return Err(Error::new("unsupported Mach-O relative path"));
    }
    Ok(base.join(value))
}

fn expand(
    config: &Config,
    importer: &Path,
    executable: Option<&Path>,
    name: &str,
) -> Result<Option<PathBuf>> {
    if let Some(tail) = name.strip_prefix("@loader_path") {
        return Ok(Some(relative(
            importer
                .parent()
                .ok_or_else(|| Error::new("missing loader directory"))?,
            tail,
        )?));
    }
    if let Some(tail) = name.strip_prefix("@executable_path") {
        let executable = executable
            .or(config.executable_context.as_deref())
            .ok_or_else(|| {
                Error::new("@executable_path requires an explicit executable context")
            })?;
        return Ok(Some(relative(
            executable
                .parent()
                .ok_or_else(|| Error::new("missing executable directory"))?,
            tail,
        )?));
    }
    if name.starts_with('/') {
        return config.map_target_path(name);
    }
    Err(Error::new(format!(
        "unsupported Mach-O lookup path {name:?}"
    )))
}

fn push_unique(paths: &mut Vec<PathBuf>, path: PathBuf) {
    let path = path.canonicalize().unwrap_or(path);
    if !paths.contains(&path) {
        paths.push(path);
    }
}

pub(super) fn inherited_paths(
    config: &Config,
    importer: &Path,
    executable: Option<&Path>,
    metadata: &BinaryMetadata,
    inherited: &[PathBuf],
) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    for rpath in &metadata.rpath {
        if let Some(path) = expand(config, importer, executable, rpath)? {
            push_unique(&mut paths, path);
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
    executable: Option<&Path>,
    name: &str,
    rpaths: &[PathBuf],
) -> Result<Vec<PathBuf>> {
    if let Some(tail) = name.strip_prefix("@rpath/") {
        crate::model::validate_relative_path(tail, false)?;
        let mut paths = rpaths.to_vec();
        for root in &config.search_roots {
            push_unique(&mut paths, root.clone());
        }
        return Ok(paths.into_iter().map(|p| p.join(tail)).collect());
    }
    Ok(expand(config, importer, executable, name)?
        .into_iter()
        .collect())
}

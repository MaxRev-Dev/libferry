//! Windows imports use case-insensitive flat filenames and explicit roots.

use crate::{
    Config,
    model::{Error, ErrorKind, Result},
    plan::{flat_name, io_error},
};
use std::{
    fs,
    path::{Path, PathBuf},
};

pub(super) fn candidates(config: &Config, importer: &Path, name: &str) -> Result<Vec<PathBuf>> {
    flat_name(name)?;
    let mut roots = Vec::new();
    let vc_runtime = crate::config::vc_runtime(name)?;
    if vc_runtime {
        roots.extend(config.redist_roots.iter().map(PathBuf::as_path));
    }
    roots.extend(importer.parent());
    roots.extend(config.search_roots.iter().map(PathBuf::as_path));
    if !vc_runtime {
        roots.extend(config.redist_roots.iter().map(PathBuf::as_path));
    }
    let mut paths = Vec::new();
    for root in roots {
        let mut matches = Vec::new();
        for entry in
            fs::read_dir(root).map_err(|e| io_error("read PE search directory", root, e))?
        {
            let entry = entry.map_err(|e| Error::io(format!("read PE search entry: {e}"), &e))?;
            if entry
                .file_name()
                .to_str()
                .is_some_and(|n| n.eq_ignore_ascii_case(name))
            {
                matches.push(entry.path());
            }
        }
        if matches.len() > 1 {
            return Err(Error::of(
                ErrorKind::Conflict,
                format!(
                    "ambiguous case-insensitive PE name {name} in {}",
                    root.display()
                ),
            ));
        }
        paths.push(matches.pop().unwrap_or_else(|| root.join(name)));
    }
    Ok(paths)
}

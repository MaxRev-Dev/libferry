//! Standalone verification: inspect the bundle, not the original input roots.

pub(crate) mod names;

use crate::{
    CheckReport, Config,
    backend::{BinaryMetadata, SignatureState},
    config::ExtraKind,
    model::{
        BinaryFormat, Diagnostic, Error, ErrorKind, FileRole, ImportKind, Result, Severity,
        safe_component, validate_relative_path,
    },
    plan::{basename, flat_name, in_dir, io_error, parent_dir, refuse_parent_reference},
    resolve::{contextual, inspect},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::PathBuf,
};

/// Expand a relative loader path lexically within the bundle. No host-loader
/// lookup or source mappings are permitted, and even a missing candidate must
/// not escape the output root.
fn expand(destination: &str, value: &str, tokens: &[&str]) -> Result<String> {
    let parent = parent_dir(destination);
    let mut parts: Vec<&str> = parent.split('/').filter(|p| *p != ".").collect();
    // Loaders accept a trailing slash on a directory.
    let path = value.strip_suffix('/').unwrap_or(value);
    for token in tokens {
        if path == *token {
            return Ok(parent.to_owned());
        }
        if let Some(rest) = path.strip_prefix(token).and_then(|r| r.strip_prefix('/')) {
            for component in rest.split('/') {
                if component == ".." {
                    if parts.pop().is_none() {
                        return Err(Error::new(format!("loader path escapes bundle: {value:?}")));
                    }
                } else if safe_component(component) && !component.contains('$') {
                    parts.push(component);
                } else {
                    return Err(Error::new(format!("unsafe relative loader path {value:?}")));
                }
            }
            return Ok(if parts.is_empty() {
                ".".to_owned()
            } else {
                parts.join("/")
            });
        }
    }
    Err(Error::new(format!("nonrelocatable loader path {value:?}")))
}

/// Candidate destinations for one bundled import, in loader order. A program
/// planned without a search path relies on its caller to supply the library folder.
pub(crate) fn candidates(
    config: &Config,
    destination: &str,
    metadata: &BinaryMetadata,
    name: &str,
) -> Result<Vec<String>> {
    let omitted = config.omits_search_path(metadata.role);
    let supplied = |name| Ok(vec![in_dir(&config.layout.library_dir, name)]);
    match metadata.format {
        BinaryFormat::Elf => {
            flat_name(name)?;
            if name.contains('$') {
                return Err(Error::new("unsupported token in ELF dependency name"));
            }
            if omitted {
                return supplied(name);
            }
            let paths = metadata.runpath.as_ref().ok_or_else(|| {
                Error::new("bundled ELF dependency requires origin-relative RUNPATH")
            })?;
            paths
                .iter()
                .map(|p| {
                    expand(destination, p, &["$ORIGIN", "${ORIGIN}"]).map(|dir| in_dir(&dir, name))
                })
                .collect()
        }
        BinaryFormat::Pe => {
            flat_name(name)?;
            Ok(vec![in_dir(parent_dir(destination), name)])
        }
        BinaryFormat::MachO => {
            if name.starts_with("@loader_path/") {
                flat_name(crate::plan::leaf(name))?;
                let path = expand(destination, name, &["@loader_path"])?;
                validate_relative_path(&path, false)?;
                Ok(vec![path])
            } else if let Some(leaf) = name.strip_prefix("@rpath/") {
                flat_name(leaf)?;
                if omitted {
                    return supplied(leaf);
                }
                if metadata.rpath.is_empty() {
                    return Err(Error::new(
                        "Mach-O @rpath dependency requires relative LC_RPATH",
                    ));
                }
                metadata
                    .rpath
                    .iter()
                    .map(|p| {
                        expand(destination, p, &["@loader_path"]).map(|dir| in_dir(&dir, leaf))
                    })
                    .collect()
            } else {
                Err(Error::new("nonrelocatable Mach-O dependency"))
            }
        }
    }
}

/// Verifies the bundle in `config.output`.
///
/// `Ok` does **not** mean the bundle is good. Problems are returned as findings,
/// so callers must test [`CheckReport::success`].
///
/// It reads only the bundle, not the seeds, search roots or a saved plan, so it
/// works after the bundle is moved. Use the same target, policy, layout, seed
/// destinations, extras and [`Config::omit_executable_search_path`] as for planning.
/// It changes nothing and runs no input.
///
/// Findings cover unsupported or unlisted files, symlinks, files outside the
/// layout, missing extras and dependencies, names and lookup paths that are not
/// relocatable, system libraries in the bundle, glibc limits, and Mach-O files
/// that are fat or lack a valid signature.
///
/// Warnings do not fail the check. They include a missing weak dependency, a
/// library left unrenamed beside its renamed copy, and two versions of one library.
/// Unrenamed copies are found only with the rename settings used for planning.
///
/// # Errors
///
/// Fails when the check cannot run: the configuration is invalid, the output is
/// missing or is not a real directory, or a directory cannot be read.
///
/// ```no_run
/// # let config: libferry::Config = unimplemented!();
/// let report = libferry::check(&config)?;
/// if !report.success() {
///     for finding in &report.findings {
///         eprintln!("{}", finding.message);
///     }
/// }
/// # Ok::<(), libferry::Error>(())
/// ```
pub fn check(config: &Config) -> Result<CheckReport> {
    config.validate()?;
    let directory = &config.output;
    if !fs::symlink_metadata(directory)
        .map_err(|e| io_error("inspect bundle", directory, e))?
        .file_type()
        .is_dir()
    {
        return Err(Error::of(
            ErrorKind::InvalidOutput,
            "bundle root must be a real directory",
        ));
    }
    let mut findings: Vec<Diagnostic> = Vec::new();
    let mut members = names::Members::new();
    let extras: BTreeMap<_, _> = config
        .extras
        .iter()
        .map(|extra| (extra.destination.as_str(), extra.kind))
        .collect();
    let mut seen_extras = BTreeSet::new();
    let mut data_members = BTreeSet::new();
    let mut directories = vec![".".to_owned()];
    let key = |name: &str| config.target.destination_key(name);
    while let Some(dir) = directories.pop() {
        let path = directory.join(&dir);
        let entries = fs::read_dir(&path).map_err(|e| io_error("read bundle", &path, e))?;
        for entry in entries {
            let entry = entry.map_err(|e| io_error("read bundle member", &path, e))?;
            let path = entry.path();
            let result = (|| {
                let name = basename(&path)?;
                flat_name(&name)?;
                let destination = in_dir(&dir, &name);
                let file_type = entry
                    .file_type()
                    .map_err(|e| io_error("inspect bundle member", &path, e))?;
                if file_type.is_dir() {
                    directories.push(destination);
                    return Ok(());
                }
                if !file_type.is_file() {
                    return Err(Error::new(
                        "bundle members must be regular files (no symlinks)",
                    ));
                }
                let exact = extras.get(destination.as_str());
                let data_extra = if exact == Some(&ExtraKind::Data) {
                    Some(destination.as_str())
                } else if exact.is_none() {
                    extras
                        .iter()
                        .filter(|(extra, kind)| {
                            **kind == ExtraKind::Data
                                && destination
                                    .strip_prefix(**extra)
                                    .is_some_and(|rest| rest.starts_with('/'))
                        })
                        .map(|(extra, _)| *extra)
                        .max_by_key(|extra| extra.len())
                } else {
                    None
                };
                if let Some(extra) = data_extra
                    && (exact.is_some() || !crate::backend::is_native_data(&path)?)
                {
                    crate::backend::validate_data(&path)?;
                    if members.contains_key(&key(&destination))
                        || !data_members.insert(key(&destination))
                    {
                        return Err(Error::new("duplicate bundle member name on target"));
                    }
                    seen_extras.insert(extra.to_owned());
                    return Ok(());
                }
                let metadata = inspect(config, &path, &mut findings)?;
                let plugin = extras.get(destination.as_str()) == Some(&ExtraKind::Plugin);
                if plugin && metadata.role != FileRole::Library {
                    return Err(Error::new("native plugin must be a library"));
                }
                let role_dir = match metadata.role {
                    FileRole::Executable => &config.layout.executable_dir,
                    _ => &config.layout.library_dir,
                };
                if config.target.format() == BinaryFormat::Pe {
                    if dir != config.layout.library_dir {
                        return Err(Error::new(
                            "PE native destinations must share one flat loading directory",
                        ));
                    }
                } else if &dir != role_dir
                    && !(metadata.role == FileRole::Library && dir == config.layout.plugin_dir)
                    && !plugin
                    && !config
                        .seeds
                        .iter()
                        .any(|seed| seed.destination.as_deref() == Some(&destination))
                {
                    return Err(Error::new(format!(
                        "native member outside configured layout: {destination}"
                    )));
                }
                if config.omits_search_path(metadata.role)
                    && (!metadata.rpath.is_empty() || metadata.runpath.is_some())
                {
                    return Err(Error::new(
                        "executable has a library search path, but omit_executable_search_path is set",
                    ));
                }
                match metadata.format {
                    BinaryFormat::Elf => {
                        if metadata.role == FileRole::Library && metadata.self_identity.is_none() {
                            return Err(Error::new(format!(
                                "ELF library {name:?} is missing its SONAME"
                            )));
                        }
                        if !metadata.rpath.is_empty() {
                            return Err(Error::new(
                                "bundle requires only origin-relative RUNPATH (no DT_RPATH)",
                            ));
                        }
                        for path in metadata.runpath.iter().flatten() {
                            expand(&destination, path, &["$ORIGIN", "${ORIGIN}"])?;
                        }
                    }
                    BinaryFormat::Pe => {}
                    BinaryFormat::MachO => {
                        if metadata.fat_input {
                            return Err(Error::new("Mach-O bundle requires thin binaries"));
                        }
                        if metadata.signature != SignatureState::Valid {
                            return Err(Error::new(
                                metadata
                                    .signature_error
                                    .as_deref()
                                    .unwrap_or("Mach-O bundle requires a valid signature"),
                            ));
                        }
                        for path in &metadata.rpath {
                            expand(&destination, path, &["@loader_path"])?;
                        }
                    }
                }
                if let Some(identity) = &metadata.self_identity {
                    let matches = match metadata.format {
                        BinaryFormat::Elf => identity == &name,
                        // PE loading uses the actual filename, not the export Name.
                        BinaryFormat::Pe => true,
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
                if plugin {
                    seen_extras.insert(destination.clone());
                }
                let destination_key = key(&destination);
                if data_members.contains(&destination_key) || members.contains_key(&destination_key)
                {
                    return Err(Error::new("duplicate bundle member name on target"));
                }
                members.insert(destination_key, (destination, path.clone(), metadata));
                Ok(())
            })();
            if let Err(error) = result {
                findings.push(contextual(error, config, &path, None).into_diagnostic());
            }
        }
    }
    for extra in extras.keys() {
        if !seen_extras.contains(*extra) {
            findings.push(
                contextual(
                    Error::new("declared extra missing from bundle"),
                    config,
                    &directory.join(extra),
                    None,
                )
                .into_diagnostic(),
            );
        }
    }
    if members.is_empty() && findings.is_empty() {
        findings.push(
            contextual(Error::new("empty native bundle"), config, directory, None)
                .into_diagnostic(),
        );
    }
    for (destination, path, metadata) in members.values() {
        for dependency in &metadata.imports {
            let name = &dependency.name;
            let result = (|| {
                if config.omits_search_path(metadata.role) {
                    refuse_parent_reference(name)?;
                }
                if config.policy.excluded(config.target, name)?.is_some() {
                    if metadata.format != BinaryFormat::MachO {
                        flat_name(name)?;
                    }
                    return Ok(());
                }
                let candidates = candidates(config, destination, metadata, name)?;
                let first = candidates
                    .iter()
                    .map(|candidate| key(candidate))
                    .find(|candidate| {
                        members.contains_key(candidate) || data_members.contains(candidate)
                    });
                if first
                    .as_ref()
                    .is_some_and(|candidate| data_members.contains(candidate))
                {
                    return Err(Error::new("declared data file shadows native dependency"));
                }
                if first.is_none() {
                    let mut error = Error::new("required dependency missing from bundle");
                    error.diagnostic.attempted_paths = candidates
                        .iter()
                        .map(|c| directory.join(c))
                        .collect::<Vec<PathBuf>>();
                    if dependency.kind == ImportKind::Weak {
                        error.diagnostic.severity = Severity::Warning;
                        error.diagnostic.message =
                            "optional weak Mach-O dependency missing from bundle".into();
                    }
                    return Err(error);
                }
                Ok(())
            })();
            if let Err(error) = result {
                findings.push(contextual(error, config, path, Some(name)).into_diagnostic());
            }
        }
    }
    findings.extend(names::unrenamed_copies(config, &members)?);
    let files = members
        .values()
        .map(|(destination, path, _)| (destination.as_str(), path.as_path()));
    findings.extend(names::repeated_versions(config, files));
    findings.sort();
    Ok(CheckReport::new(findings))
}

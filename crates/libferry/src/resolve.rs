//! Recursive native closure discovery with explicit target loader contexts.

mod elf;
mod macho;
mod pe;

use crate::{
    Config,
    backend::{BinaryMetadata, EditingBackend, Import, LiefBackend},
    model::{BinaryFormat, Diagnostic, Error, ErrorKind, FileRole, ImportKind, Result, Severity},
    plan::{deleted_input, io_error},
};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
    path::{Path, PathBuf},
};

pub(crate) struct Node {
    pub metadata: BinaryMetadata,
    pub edges: Vec<(Import, Edge)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Edge {
    Bundled(PathBuf),
    System(String),
    MissingWeak(String),
}

fn push_unique(paths: &mut Vec<PathBuf>, path: PathBuf) {
    // Canonicalize existing directories to keep cycles finite while
    // preserving search order; nonexistent paths simply do not resolve.
    let path = path.canonicalize().unwrap_or(path);
    if !paths.contains(&path) {
        paths.push(path);
    }
}

pub(crate) fn contextual(
    mut error: Error,
    config: &Config,
    path: &Path,
    dependency: Option<&str>,
) -> Error {
    error.diagnostic.target = Some(config.target);
    error.diagnostic.binary = Some(path.to_path_buf());
    if let Some(dependency) = dependency {
        error.diagnostic.dependency = Some(dependency.to_owned());
    }
    error
}

pub(crate) fn canonical_file(path: &Path) -> Result<PathBuf> {
    let source = path
        .canonicalize()
        .map_err(|e| io_error("resolve", path, e))?;
    if !source.is_file() {
        return Err(Error::of(
            ErrorKind::UnsupportedInput,
            format!("not a regular source file: {}", path.display()),
        ));
    }
    Ok(source)
}

pub(crate) fn inspect(
    config: &Config,
    source: &Path,
    warnings: &mut Vec<Diagnostic>,
) -> Result<BinaryMetadata> {
    let metadata = LiefBackend.inspect(source, config.target)?;
    let version_warnings = config
        .policy
        .check_versions(&metadata)
        .map_err(|e| contextual(e, config, source, None))?;
    warnings.extend(version_warnings.into_iter().map(|mut warning| {
        warning.target = Some(config.target);
        warning.binary = Some(source.to_path_buf());
        warning
    }));
    let basename = source
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| Error::of(ErrorKind::UnsupportedInput, "non-UTF-8 source name"))?;
    for name in std::iter::once(basename).chain(metadata.self_identity.as_deref()) {
        if let Some(rule) = config.policy.excluded(config.target, name)? {
            return Err(contextual(
                Error::of(
                    ErrorKind::PolicyViolation,
                    format!("system library must not be bundled ({rule})"),
                ),
                config,
                source,
                Some(name),
            ));
        }
    }
    Ok(metadata)
}

/// Resolve each file from the directory its target loader uses. On macOS,
/// dyld follows symlinks to the real file for `@loader_path` and
/// `@executable_path`; otherwise preserve a symlink alias's loader directory
/// while deduplicating its canonical source. Revisit different loader
/// contexts and reject divergent resolutions rather than silently choosing a
/// single result for all contexts.
///
/// The caller must have resolved the seeds and plugins, so that a missing one has been
/// deleted since.
pub(crate) fn discover(
    config: &Config,
    warnings: &mut Vec<Diagnostic>,
) -> Result<BTreeMap<PathBuf, Node>> {
    walk(config, warnings).map_err(|e| deleted_input(e.or_kind(ErrorKind::UnsupportedInput)))
}

fn walk(config: &Config, warnings: &mut Vec<Diagnostic>) -> Result<BTreeMap<PathBuf, Node>> {
    // The context may name a target path that does not exist on this host.
    let executable_context = config
        .executable_context
        .as_ref()
        .map(|path| path.canonicalize().unwrap_or_else(|_| path.clone()));
    let mut queue: VecDeque<_> = config
        .seeds
        .iter()
        .map(|seed| seed.path.clone())
        .chain(
            config
                .extras
                .iter()
                .filter(|extra| extra.kind == crate::config::ExtraKind::Plugin)
                .map(|extra| extra.source.clone()),
        )
        .map(|path| (path, Vec::<PathBuf>::new(), executable_context.clone()))
        .collect();
    let mut nodes: BTreeMap<PathBuf, Node> = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let mut names = BTreeMap::<String, PathBuf>::new();
    while let Some((loaded, inherited, executable)) = queue.pop_front() {
        let source = canonical_file(&loaded)?;
        let loaded = if config.target.format() == BinaryFormat::MachO {
            source.clone()
        } else {
            loaded
                .parent()
                .ok_or_else(|| Error::new("source has no parent"))?
                .canonicalize()
                .map_err(|e| Error::io(format!("resolve loader directory: {e}"), &e))?
                .join(
                    loaded
                        .file_name()
                        .ok_or_else(|| Error::new("source has no filename"))?,
                )
        };
        if !seen.insert((
            source.clone(),
            loaded.clone(),
            inherited.clone(),
            executable.clone(),
        )) {
            continue;
        }
        let metadata = if let Some(node) = nodes.get(&source) {
            node.metadata.clone()
        } else {
            let metadata = inspect(config, &source, warnings)?;
            if metadata.format == BinaryFormat::Elf
                && metadata
                    .rpath
                    .iter()
                    .chain(metadata.runpath.iter().flatten())
                    .any(String::is_empty)
            {
                let mut warning = contextual(
                    Error::new("empty ELF search path entry (the current directory) ignored"),
                    config,
                    &source,
                    None,
                )
                .into_diagnostic();
                warning.severity = Severity::Warning;
                warnings.push(warning);
            }
            metadata
        };
        // glibc finds a program's $ORIGIN through /proc/self/exe, which names
        // the real file. A library keeps the directory it was opened from.
        let loaded =
            if metadata.format == BinaryFormat::Elf && metadata.role == FileRole::Executable {
                source.clone()
            } else {
                loaded
            };
        let executable = if metadata.role == FileRole::Executable && executable.is_none() {
            Some(loaded.clone())
        } else {
            executable
        };
        let child_rpath = match metadata.format {
            BinaryFormat::Elf => elf::inherited_paths(config, &loaded, &metadata, &inherited),
            BinaryFormat::MachO => macho::inherited_paths(
                config,
                &loaded,
                executable.as_deref(),
                &metadata,
                &inherited,
            ),
            BinaryFormat::Pe => Ok(Vec::new()),
        }
        .map_err(|e| contextual(e, config, &source, None))?;
        let mut edges = Vec::new();
        for import in &metadata.imports {
            let result = (|| -> Result<Edge> {
                if let Some(rule) = config.policy.excluded(config.target, &import.name)? {
                    if metadata.format != BinaryFormat::MachO && import.name.contains(['/', '$', '\\']) {
                        return Err(Error::new("system dependencies must use a basename, not a build-specific path"));
                    }
                    if config.policy.rules.iter().any(|r| r.id == rule && !r.hard) {
                        let basename = import.name.rsplit('/').next().unwrap_or(&import.name);
                        for root in &config.search_roots {
                            let local = if config.target.format() == BinaryFormat::Pe {
                                fs::read_dir(root).into_iter().flatten().filter_map(|entry| entry.ok())
                                    .filter(|entry| entry.file_name().to_str().is_some_and(|name| name.eq_ignore_ascii_case(basename)))
                                    .map(|entry| entry.path()).filter(|path| path.is_file()).min()
                            } else {
                                let path = root.join(basename);
                                path.is_file().then_some(path)
                            };
                            if let Some(local) = local {
                                let mut warning = contextual(
                                    Error::new(format!("local copy {} excluded by soft system policy {rule}; add policy.include to override", local.display())),
                                    config, &source, Some(&import.name),
                                ).into_diagnostic();
                                warning.severity = Severity::Warning;
                                if !warnings.contains(&warning) {
                                    warnings.push(warning);
                                }
                            }
                        }
                    }
                    return Ok(Edge::System(rule));
                }
                let paths = match metadata.format {
                    BinaryFormat::Elf => elf::candidates(config, &loaded, &metadata, &inherited, &import.name)?,
                    BinaryFormat::Pe => pe::candidates(config, &loaded, &import.name)?,
                    BinaryFormat::MachO => macho::candidates(config, &loaded, executable.as_deref(), &import.name, &child_rpath)?,
                };
                let name_key = if metadata.format == BinaryFormat::Pe { import.name.to_ascii_lowercase() } else { import.name.clone() };
                for path in &paths {
                    let found = match fs::symlink_metadata(path) {
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(e) => return Err(io_error("inspect candidate", path, e)),
                        Ok(found) => found,
                    };
                    let resolved = canonical_file(path).map_err(|e| {
                        if !found.is_symlink() || e.io_kind() != Some(std::io::ErrorKind::NotFound) {
                            return e;
                        }
                        let mut err = Error::of(ErrorKind::MissingDependency, "dependency is a symbolic link to a missing file");
                        err.diagnostic.attempted_paths = vec![path.clone()];
                        err
                    })?;
                    // The chosen target must be compatible; do not silently
                    // bypass a conflicting candidate to use a later root.
                    if let Some(previous) = names.get(&name_key)
                        && previous != &resolved
                    {
                        return Err(Error::of(ErrorKind::Conflict, format!("conflicting resolutions of {}: {} and {}", import.name, previous.display(), resolved.display())));
                    }
                    names.insert(name_key.clone(), resolved.clone());
                    queue.push_back((path.clone(), child_rpath.clone(), executable.clone()));
                    return Ok(Edge::Bundled(resolved));
                }
                if import.kind == ImportKind::Weak {
                    return Ok(Edge::MissingWeak("optional weak Mach-O dependency not found".into()));
                }
                let mut err = Error::of(ErrorKind::MissingDependency, "required dependency not found; provide an explicit target search root or mapping");
                err.diagnostic.attempted_paths = paths;
                Err(err)
            })().map_err(|e| contextual(e, config, &source, Some(&import.name)))?;
            edges.push((import.clone(), result));
        }
        if let Some(previous) = nodes.get(&source) {
            if previous.edges != edges {
                return Err(contextual(
                    Error::of(
                        ErrorKind::Conflict,
                        "conflicting dependency resolution across loader contexts",
                    ),
                    config,
                    &source,
                    None,
                ));
            }
        } else {
            nodes.insert(source, Node { metadata, edges });
        }
    }
    Ok(nodes)
}

//! Read-only deterministic flat ELF planning.

use crate::{
    Config, EditingBackend, Plan,
    backend::LiefBackend,
    config::RenameMode,
    model::{
        BinaryFormat, DependencyResolution, Edits, Error, FileKind, FileRole, ImportRename,
        PlannedFile, ResolvedImport, Result, VersionDependencyChange, validate_relative_path,
    },
    resolve::{self, Edge},
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};

pub(crate) fn io_error(action: &str, path: &Path, error: std::io::Error) -> Error {
    Error::new(format!("{action} {}: {error}", path.display()))
}

pub(crate) fn require_flat(config: &Config) -> Result<()> {
    config.validate()?;
    if config.target.format() != BinaryFormat::Elf {
        return Err(Error::new("only Linux ELF targets are supported yet"));
    }
    if [
        &config.layout.library_dir,
        &config.layout.executable_dir,
        &config.layout.plugin_dir,
        &config.layout.data_dir,
    ]
    .iter()
    .any(|dir| *dir != ".")
        || !config.extras.is_empty()
    {
        return Err(Error::new("only flat native bundles are supported yet"));
    }
    Ok(())
}

pub(crate) fn basename(path: &Path) -> Result<String> {
    path.file_name()
        .and_then(|s| s.to_str())
        .map(str::to_owned)
        .ok_or_else(|| Error::new(format!("invalid UTF-8 filename: {}", path.display())))
}

pub(crate) fn flat_name(name: &str) -> Result<()> {
    validate_relative_path(name, false)?;
    if name.contains('/') {
        return Err(Error::new(format!("not a flat filename: {name:?}")));
    }
    Ok(())
}

/// Preserve the `.so` extension and any following ABI version components.
fn suffixed_elf_name(name: &str, suffix: &str) -> String {
    let index = name
        .rmatch_indices(".so")
        .find(|(i, _)| name[*i + 3..].is_empty() || name[*i + 3..].starts_with('.'))
        .map_or(name.len(), |(i, _)| i);
    format!("{}{suffix}{}", &name[..index], &name[index..])
}

pub(crate) fn sha256(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path).map_err(|e| io_error("open", path, e))?;
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 65536];
    loop {
        let count = file
            .read(&mut buffer)
            .map_err(|e| io_error("hash", path, e))?;
        if count == 0 {
            break;
        }
        hash.update(&buffer[..count]);
    }
    Ok(format!("{:x}", hash.finalize()))
}

pub(crate) fn absent_path(path: &Path) -> Result<PathBuf> {
    let parent = path
        .parent()
        .ok_or_else(|| Error::new("path has no parent"))?;
    let parent = parent
        .canonicalize()
        .map_err(|e| io_error("resolve parent directory", parent, e))?;
    let path = parent.join(basename(path)?);
    match fs::symlink_metadata(&path) {
        Ok(_) => Err(Error::new(format!(
            "output already exists: {}",
            path.display()
        ))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(path),
        Err(e) => Err(io_error("inspect output", &path, e)),
    }
}

fn overlaps(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

pub(crate) fn protect_sources(
    config: &Config,
    output: &Path,
    sources: impl Iterator<Item = PathBuf>,
    require_roots: bool,
) -> Result<()> {
    for root in config
        .search_roots
        .iter()
        .chain(config.redist_roots.iter())
        .chain(config.path_mappings.iter().map(|m| &m.host_root))
    {
        let root = match root.canonicalize() {
            Ok(path) => path,
            Err(e) if !require_roots && e.kind() == std::io::ErrorKind::NotFound => root.clone(),
            Err(e) => return Err(io_error("resolve input root", root, e)),
        };
        if require_roots && !root.is_dir() {
            return Err(Error::new(format!(
                "input root is not a directory: {}",
                root.display()
            )));
        }
        if overlaps(output, &root) {
            return Err(Error::new(format!(
                "output overlaps input root {}",
                root.display()
            )));
        }
    }
    for source in sources {
        let source = resolve::canonical_file(&source)?;
        if let Some(parent) = source.parent()
            && overlaps(parent, output)
        {
            return Err(Error::new(format!(
                "output overlaps source directory {}",
                parent.display()
            )));
        }
    }
    Ok(())
}

/// Produce a deterministic saved plan without writing to the input or output.
pub fn plan(config: &Config) -> Result<Plan> {
    require_flat(config)?;
    if config.seeds.is_empty() {
        return Err(Error::new("at least one seed is required"));
    }
    let mut config = config.clone();
    config.output = absent_path(&config.output)?;
    protect_sources(
        &config,
        &config.output,
        config.seeds.iter().map(|s| s.path.clone()),
        true,
    )?;
    let nodes = resolve::discover(&config)?;
    protect_sources(&config, &config.output, nodes.keys().cloned(), true)?;
    let mut public_names = BTreeMap::new();
    for seed in &config.seeds {
        let source = resolve::canonical_file(&seed.path)?;
        let metadata = &nodes[&source].metadata;
        let role = seed.role.unwrap_or(metadata.role);
        if role != metadata.role || role == FileRole::Plugin {
            return Err(Error::new(format!(
                "seed role does not match ELF binary {}",
                seed.path.display()
            )));
        }
        let name = seed
            .destination
            .clone()
            .map_or_else(|| basename(&seed.path), Ok)?;
        flat_name(&name)?;
        if let Some(previous) = public_names.insert(source, name.clone())
            && previous != name
        {
            return Err(Error::new(format!(
                "conflicting public seed names: {previous} and {name}"
            )));
        }
    }
    let mut names = BTreeMap::new();
    for (source, node) in &nodes {
        let mut name = if let Some(name) = public_names.get(source) {
            name.clone()
        } else if let Some(identity) = &node.metadata.self_identity {
            identity.clone()
        } else {
            basename(source)?
        };
        flat_name(&name)?;
        if let Some(rule) = config.policy.excluded(&name)? {
            return Err(Error::new(format!(
                "cannot stage system-library destination {name} ({rule})"
            )));
        }
        let digest = sha256(source)?;
        if node.metadata.role == FileRole::Library
            && !public_names.contains_key(source)
            && !config.rename.keeps(&name)
        {
            let suffix = match config.rename.mode {
                RenameMode::None => None,
                RenameMode::Suffix => config.rename.suffix.clone(),
                RenameMode::Hash => Some(format!("-{}", &digest[..16])),
            };
            if let Some(suffix) = suffix {
                name = suffixed_elf_name(&name, &suffix);
                flat_name(&name)?;
                if let Some(rule) = config.policy.excluded(&name)? {
                    return Err(Error::new(format!(
                        "cannot stage system-library destination {name} ({rule})"
                    )));
                }
            }
        }
        names.insert(source.clone(), (name, digest));
    }
    let mut files = Vec::new();
    for (source, node) in &nodes {
        let (destination, digest) = &names[source];
        let mut edits = Edits::default();
        let metadata = &node.metadata;
        if metadata.role == FileRole::Library
            && metadata.self_identity.as_ref() != Some(destination)
        {
            edits.self_identity = Some(destination.clone());
        }
        if !metadata.rpath.is_empty()
            || metadata.runpath.as_deref() != Some(&["$ORIGIN".to_owned()])
        {
            edits.lookup_paths = Some(vec!["$ORIGIN".into()]);
        }
        let mut imports = Vec::new();
        for (import, edge) in &node.edges {
            let resolution = match edge {
                Edge::System(rule) => DependencyResolution::System { rule: rule.clone() },
                Edge::Bundled(source) => {
                    let new_name = &names[source].0;
                    if &import.name != new_name {
                        let edit = ImportRename {
                            old_name: import.name.clone(),
                            new_name: new_name.clone(),
                            kind: import.kind,
                        };
                        if !edits.imports.contains(&edit) {
                            edits.imports.push(edit);
                        }
                        if !import.version_requirements.is_empty() {
                            let edit = VersionDependencyChange {
                                old_name: import.name.clone(),
                                new_name: new_name.clone(),
                            };
                            if !edits.version_dependencies.contains(&edit) {
                                edits.version_dependencies.push(edit);
                            }
                        }
                    }
                    DependencyResolution::Bundled {
                        destination: new_name.clone(),
                    }
                }
            };
            imports.push(ResolvedImport {
                name: import.name.clone(),
                kind: import.kind,
                resolution,
            });
        }
        LiefBackend.check_capability(source, config.target, &edits)?;
        files.push(PlannedFile {
            source: source.clone(),
            sha256: digest.clone(),
            destination: destination.clone(),
            kind: FileKind::Native,
            role: metadata.role,
            imports,
            edits,
            sign: false,
        });
    }
    Plan::new(config, files, Vec::new())
}

impl Plan {
    /// Save the reviewed plan to a new file outside the sources and output.
    pub fn save(&self, path: &Path) -> Result<()> {
        let json = self.to_json()?;
        let path = absent_path(path)?;
        if overlaps(&path, &self.output_root) {
            return Err(Error::new("plan file must be outside the output directory"));
        }
        protect_sources(
            &self.config,
            &path,
            self.files.iter().map(|f| f.source.clone()),
            false,
        )?;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|e| io_error("create plan file", &path, e))?;
        if let Err(error) = file.write_all(json.as_bytes()) {
            drop(file);
            let _ = fs::remove_file(&path);
            return Err(io_error("write plan file", &path, error));
        }
        Ok(())
    }
}

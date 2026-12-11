//! Read-only deterministic flat native planning.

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

fn suffixed_name(format: BinaryFormat, name: &str, suffix: &str) -> String {
    if format == BinaryFormat::Elf {
        return suffixed_elf_name(name, suffix);
    }
    let index = if format == BinaryFormat::Pe {
        name.to_ascii_lowercase()
            .rfind(".dll")
            .unwrap_or(name.len())
    } else if let Some(stem) = name.strip_suffix(".dylib") {
        let mut stem = stem;
        while let Some((prefix, version)) = stem.rsplit_once('.') {
            if version.is_empty() || !version.bytes().all(|b| b.is_ascii_digit()) {
                break;
            }
            stem = prefix;
        }
        stem.len()
    } else {
        name.len()
    };
    format!("{}{suffix}{}", &name[..index], &name[index..])
}

pub(crate) fn reference_name(config: &Config, destination: &str) -> String {
    if config.target.format() != BinaryFormat::MachO {
        return destination.to_owned();
    }
    let prefix = if config.layout.macho_identity_style == crate::config::MachoIdentityStyle::Rpath {
        "@rpath"
    } else {
        "@loader_path"
    };
    format!("{prefix}/{destination}")
}

pub(crate) fn name_matches(config: &Config, destination: &str, reference: &str) -> bool {
    let expected = reference_name(config, destination);
    if config.target.format() == BinaryFormat::Pe {
        expected.eq_ignore_ascii_case(reference)
    } else {
        expected == reference
    }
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
                "seed role does not match native binary {}",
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
        } else if node.metadata.format != BinaryFormat::Pe
            && let Some(identity) = &node.metadata.self_identity
        {
            if node.metadata.format == BinaryFormat::MachO {
                identity.rsplit('/').next().unwrap_or(identity).to_owned()
            } else {
                identity.clone()
            }
        } else {
            basename(source)?
        };
        flat_name(&name)?;
        if let Some(rule) = config.policy.excluded(config.target, &name)? {
            return Err(Error::new(format!(
                "cannot stage system-library destination {name} ({rule})"
            )));
        }
        let digest = sha256(source)?;
        if node.metadata.role == FileRole::Library
            && !public_names.contains_key(source)
            && !config.rename.keeps(config.target, &name)
            && !(config.target.format() == BinaryFormat::Pe
                && (crate::config::vc_runtime(&name)?
                    || node.metadata.signature == crate::model::SignatureState::Present))
        {
            let suffix = match config.rename.mode {
                RenameMode::None => None,
                RenameMode::Suffix => config.rename.suffix.clone(),
                RenameMode::Hash => Some(format!("-{}", &digest[..16])),
            };
            if let Some(suffix) = suffix {
                name = suffixed_name(config.target.format(), &name, &suffix);
                flat_name(&name)?;
                if let Some(rule) = config.policy.excluded(config.target, &name)? {
                    return Err(Error::new(format!(
                        "cannot stage system-library destination {name} ({rule})"
                    )));
                }
            }
        }
        names.insert(source.clone(), (name, digest));
    }
    let mut files = Vec::new();
    let mut warnings = Vec::new();
    for (source, node) in &nodes {
        let (destination, digest) = &names[source];
        let mut edits = Edits::default();
        let metadata = &node.metadata;
        let identity = reference_name(&config, destination);
        if metadata.role == FileRole::Library
            && (metadata.format == BinaryFormat::Elf || metadata.self_identity.is_some())
            && metadata.self_identity.as_ref() != Some(&identity)
            && !(metadata.format == BinaryFormat::Pe
                && metadata
                    .self_identity
                    .as_ref()
                    .is_some_and(|s| s.eq_ignore_ascii_case(destination)))
        {
            edits.self_identity = Some(identity);
        }
        match metadata.format {
            BinaryFormat::Elf
                if !metadata.rpath.is_empty()
                    || metadata.runpath.as_deref() != Some(&["$ORIGIN".to_owned()]) =>
            {
                edits.lookup_paths = Some(vec!["$ORIGIN".into()]);
            }
            BinaryFormat::MachO => {
                let paths = if config.layout.macho_identity_style
                    == crate::config::MachoIdentityStyle::Rpath
                {
                    vec!["@loader_path".into()]
                } else {
                    Vec::new()
                };
                if metadata.rpath != paths {
                    edits.lookup_paths = Some(paths);
                }
                if metadata.fat_input {
                    edits.select_slice = Some(metadata.architecture);
                }
            }
            _ => {}
        }
        let mut imports = Vec::new();
        for (import, edge) in &node.edges {
            let resolution = match edge {
                Edge::System(rule) => DependencyResolution::System { rule: rule.clone() },
                Edge::MissingWeak(reason) => {
                    let name = import.name.rsplit('/').next().unwrap_or(&import.name);
                    flat_name(name)?;
                    if names.values().any(|(destination, _)| destination == name) {
                        return Err(resolve::contextual(
                            Error::new(
                                "unresolved weak dependency would collide with a bundled filename",
                            ),
                            &config,
                            source,
                            Some(&import.name),
                        ));
                    }
                    let new_name = reference_name(&config, name);
                    if import.name != new_name {
                        let edit = ImportRename {
                            old_name: import.name.clone(),
                            new_name,
                            kind: import.kind,
                        };
                        if !edits.imports.contains(&edit) {
                            edits.imports.push(edit);
                        }
                    }
                    let mut diagnostic = resolve::contextual(
                        Error::new(reason),
                        &config,
                        source,
                        Some(&import.name),
                    )
                    .0;
                    diagnostic.severity = crate::model::Severity::Warning;
                    warnings.push(diagnostic);
                    DependencyResolution::MissingWeak {
                        reason: reason.clone(),
                    }
                }
                Edge::Bundled(source) => {
                    let destination = &names[source].0;
                    let new_name = &reference_name(&config, destination);
                    if &import.name != new_name
                        && !(metadata.format == BinaryFormat::Pe
                            && import.name.eq_ignore_ascii_case(new_name))
                    {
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
                        destination: destination.clone(),
                    }
                }
            };
            imports.push(ResolvedImport {
                name: import.name.clone(),
                kind: import.kind,
                resolution,
            });
        }
        if metadata.format == BinaryFormat::Pe {
            if edits != Edits::default()
                && metadata.signature == crate::model::SignatureState::Present
            {
                if !config.allow_pe_signature_loss {
                    return Err(resolve::contextual(
                        Error::new("PE signature-loss consent required for edit"),
                        &config,
                        source,
                        None,
                    ));
                }
                edits.remove_pe_signature = true;
            }
            edits.pe_backend = crate::pe_edit::backend(
                source,
                &crate::backend::parse_pe(source, config.target)?,
                &edits,
            )
            .map_err(|e| resolve::contextual(e, &config, source, None))?;
        } else {
            LiefBackend.check_capability(source, config.target, &edits)?;
        }
        let sign = metadata.format == BinaryFormat::MachO
            && (edits != Edits::default()
                || metadata.signature == crate::model::SignatureState::Absent);
        files.push(PlannedFile {
            source: source.clone(),
            sha256: digest.clone(),
            destination: destination.clone(),
            kind: FileKind::Native,
            role: metadata.role,
            imports,
            edits,
            sign,
        });
    }
    Plan::new(config, files, warnings)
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

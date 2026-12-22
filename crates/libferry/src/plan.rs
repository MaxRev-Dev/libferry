//! Read-only deterministic native bundle planning.

use crate::{
    Config, Plan,
    backend::{BinaryMetadata, EditingBackend, LiefBackend, SignatureState},
    config::{ExtraKind, MachoIdentityStyle, RenameMode, Seed},
    model::{
        BinaryFormat, DependencyResolution, Diagnostic, Edits, Error, ErrorKind, FileKind,
        FileRole, ImportRename, PlannedFile, ResolvedImport, Result, Severity,
        VersionDependencyChange, invalid_config, validate_relative_path,
    },
    resolve::{self, Edge, Node},
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};

pub(crate) fn io_error(action: &str, path: &Path, error: std::io::Error) -> Error {
    Error::io(format!("{action} {}: {error}", path.display()), &error)
}

pub(crate) fn basename(path: &Path) -> Result<String> {
    path.file_name()
        .and_then(|s| s.to_str())
        .map(str::to_owned)
        .ok_or_else(|| {
            Error::of(
                ErrorKind::UnsupportedInput,
                format!("invalid UTF-8 filename: {}", path.display()),
            )
        })
}

pub(crate) fn flat_name(name: &str) -> Result<()> {
    validate_relative_path(name, false).map_err(|e| e.with_kind(ErrorKind::UnsupportedInput))?;
    if name.contains('/') {
        return Err(Error::of(
            ErrorKind::UnsupportedInput,
            format!("not a flat filename: {name:?}"),
        ));
    }
    Ok(())
}

/// Length of the name before its extension and ABI version, where a rename adds
/// its text.
pub(crate) fn stem_len(format: BinaryFormat, name: &str) -> usize {
    match format {
        BinaryFormat::Elf => name
            .rmatch_indices(".so")
            .find(|(i, _)| name[*i + 3..].is_empty() || name[*i + 3..].starts_with('.'))
            .map_or(name.len(), |(i, _)| i),
        BinaryFormat::Pe => name
            .to_ascii_lowercase()
            .rfind(".dll")
            .unwrap_or(name.len()),
        BinaryFormat::MachO => {
            let Some(mut stem) = name.strip_suffix(".dylib") else {
                return name.len();
            };
            while let Some((prefix, version)) = stem.rsplit_once('.') {
                if version.is_empty() || !version.bytes().all(|b| b.is_ascii_digit()) {
                    break;
                }
                stem = prefix;
            }
            stem.len()
        }
    }
}

pub(crate) fn suffixed_name(format: BinaryFormat, name: &str, suffix: &str) -> String {
    let (stem, rest) = name.split_at(stem_len(format, name));
    format!("{stem}{suffix}{rest}")
}

/// Whether the rename settings cover this file, unless it is a seed or plugin.
pub(crate) fn renameable(config: &Config, metadata: &BinaryMetadata, name: &str) -> Result<bool> {
    Ok(metadata.role == FileRole::Library
        && !config.rename.keeps(config.target, name)
        && !(config.target.format() == BinaryFormat::Pe
            && (crate::config::vc_runtime(name)? || metadata.signature == SignatureState::Present)))
}

/// Slash-separated bundle directories, independent of the planning host.
pub(crate) fn parent_dir(destination: &str) -> &str {
    destination.rsplit_once('/').map_or(".", |(dir, _)| dir)
}

pub(crate) fn leaf(destination: &str) -> &str {
    destination.rsplit('/').next().unwrap_or(destination)
}

pub(crate) fn in_dir(dir: &str, name: &str) -> String {
    if dir == "." {
        name.to_owned()
    } else {
        format!("{dir}/{name}")
    }
}

fn role_dir(config: &Config, role: FileRole) -> &str {
    match role {
        FileRole::Library => &config.layout.library_dir,
        FileRole::Executable => &config.layout.executable_dir,
        FileRole::Plugin => &config.layout.plugin_dir,
        FileRole::Data => &config.layout.data_dir,
    }
}

/// Relative path from an importer's directory to another bundle directory.
fn relative_dir(from: &str, to: &str) -> String {
    let parts = |dir: &str| {
        dir.split('/')
            .filter(|p| *p != ".")
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    let from = parts(from);
    let to = parts(to);
    let common = from.iter().zip(&to).take_while(|(a, b)| a == b).count();
    std::iter::repeat_n("..", from.len() - common)
        .chain(to[common..].iter().map(String::as_str))
        .collect::<Vec<_>>()
        .join("/")
}

fn lookup_path(token: &str, importer: &str, destination: &str) -> String {
    let relative = relative_dir(parent_dir(importer), parent_dir(destination));
    if relative.is_empty() {
        token.to_owned()
    } else {
        format!("{token}/{relative}")
    }
}

pub(crate) fn reference_name(config: &Config, importer: &str, destination: &str) -> String {
    let name = leaf(destination);
    if config.target.format() != BinaryFormat::MachO {
        return name.to_owned();
    }
    if config.layout.macho_identity_style == MachoIdentityStyle::Rpath {
        format!("@rpath/{name}")
    } else {
        format!(
            "{}/{name}",
            lookup_path("@loader_path", importer, destination)
        )
    }
}

pub(crate) fn name_matches(
    config: &Config,
    importer: &str,
    destination: &str,
    reference: &str,
) -> bool {
    let expected = reference_name(config, importer, destination);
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
        .ok_or_else(|| Error::of(ErrorKind::InvalidOutput, "path has no parent"))?;
    // A bare file name is in the current folder.
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let parent = parent
        .canonicalize()
        .map_err(|e| io_error("resolve parent directory", parent, e))?;
    let name = path.file_name().ok_or_else(|| {
        Error::of(
            ErrorKind::InvalidOutput,
            format!("path does not end in a name: {}", path.display()),
        )
    })?;
    let name = name.to_str().ok_or_else(|| {
        Error::of(
            ErrorKind::InvalidOutput,
            format!("name is not valid UTF-8: {}", path.display()),
        )
    })?;
    let path = parent.join(name);
    match fs::symlink_metadata(&path) {
        Ok(_) => Err(Error::of(
            ErrorKind::InvalidOutput,
            format!("output already exists: {}", path.display()),
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(path),
        Err(e) => Err(io_error("inspect output", &path, e)),
    }
}

/// For a source that was inspected before: if it is missing or no longer a file, it
/// has changed since.
pub(crate) fn changed_source(error: Error) -> Error {
    if error.io_kind() == Some(std::io::ErrorKind::NotFound)
        || error.kind() == ErrorKind::UnsupportedInput
    {
        error.with_kind(ErrorKind::ChangedInput)
    } else {
        error
    }
}

/// For work on files and folders that were all found before: a missing one has been
/// deleted since.
pub(crate) fn deleted_input(error: Error) -> Error {
    if error.kind() == ErrorKind::Io && error.io_kind() == Some(std::io::ErrorKind::NotFound) {
        error.with_kind(ErrorKind::ChangedInput)
    } else {
        error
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
            return Err(invalid_config(format!(
                "input root is not a directory: {}",
                root.display()
            )));
        }
        if overlaps(output, &root) {
            return Err(Error::of(
                ErrorKind::InvalidOutput,
                format!("output overlaps input root {}", root.display()),
            ));
        }
    }
    for source in sources {
        let source = resolve::canonical_file(&source)?;
        if let Some(parent) = source.parent()
            && overlaps(parent, output)
        {
            return Err(Error::of(
                ErrorKind::InvalidOutput,
                format!("output overlaps source directory {}", parent.display()),
            ));
        }
    }
    Ok(())
}

/// Inspects the seeds and plugin extras, resolves their dependencies
/// recursively from the configured paths, and records every file, rename and
/// signing decision. Inputs are never executed, and nothing is written.
///
/// Guarantees:
///
/// - The host loader's search paths and environment are not used.
/// - The same inputs and configuration give the same plan.
/// - A required dependency that cannot be resolved is an error.
/// - Missing Mach-O weak dependencies, and two versions of one library, are
///   recorded in [`Plan::warnings`].
///
/// The output directory must not exist, but its parent must.
///
/// # Errors
///
/// Fails when:
///
/// - the configuration is invalid, or has no seed or plugin;
/// - the output exists, or overlaps an input root or a source directory;
/// - an input is missing, cannot be parsed or does not match the target;
/// - a dependency is unresolved or resolves to conflicting files;
/// - two files get the same destination;
/// - a system library would be bundled, or the glibc floor is exceeded;
/// - a needed edit is unsupported or lacks signature-loss consent;
/// - an executable planned without a search path needs a library outside
///   [`Layout::library_dir`](crate::config::Layout::library_dir), or refers to one
///   through a parent folder;
/// - a data extra is a native binary.
///
/// ```no_run
/// # let config: libferry::Config = unimplemented!();
/// let plan = libferry::plan(&config)?;
/// plan.save(std::path::Path::new("plan.json"))?;
/// # Ok::<(), libferry::Error>(())
/// ```
pub fn plan(config: &Config) -> Result<Plan> {
    config.validate()?;
    if config.seeds.is_empty()
        && !config
            .extras
            .iter()
            .any(|extra| extra.kind == ExtraKind::Plugin)
    {
        return Err(invalid_config("at least one seed is required"));
    }
    let mut config = config.clone();
    config.extras = crate::config::expand_extras(&config.extras)?;
    config.validate()?;
    config.output = absent_path(&config.output)?;
    protect_sources(
        &config,
        &config.output,
        config
            .seeds
            .iter()
            .map(|s| s.path.clone())
            .chain(config.extras.iter().map(|e| e.source.clone())),
        true,
    )?;
    let mut warnings = Vec::new();
    let nodes = resolve::discover(&config, &mut warnings)?;
    plan_discovered(config, &nodes, warnings)
}

/// Makes the decisions for the files that [`resolve::discover`] found.
fn plan_discovered(
    config: Config,
    nodes: &BTreeMap<PathBuf, Node>,
    mut warnings: Vec<Diagnostic>,
) -> Result<Plan> {
    protect_sources(&config, &config.output, nodes.keys().cloned(), true)
        .map_err(changed_source)?;
    let public = public_destinations(&config, nodes)?;
    let placements = assign_destinations(&config, nodes, &public)?;
    let mut files = plan_natives(&config, nodes, &placements, &mut warnings)?;
    check_omitted_search_paths(&config, &files)?;
    let native = files
        .iter()
        .map(|file| (file.destination.as_str(), file.source.as_path()));
    warnings.extend(crate::check::names::repeated_versions(&config, native));
    plan_data(&config, &mut files)?;
    Plan::new(config, files, warnings)
}

/// Where one discovered native file goes, with its original SHA-256.
struct Placement {
    destination: String,
    sha256: String,
    role: FileRole,
}

/// Discovery and placement cover every file, unless a path resolves to another file
/// than before.
fn changed_while_planning(source: &Path) -> Error {
    Error::of(
        ErrorKind::ChangedInput,
        format!("input changed while planning: {}", source.display()),
    )
}

fn placement<'a>(
    placements: &'a BTreeMap<PathBuf, Placement>,
    source: &Path,
) -> Result<&'a Placement> {
    placements
        .get(source)
        .ok_or_else(|| changed_while_planning(source))
}

/// Destinations and roles chosen by the seeds and native plugin extras.
fn public_destinations(
    config: &Config,
    nodes: &BTreeMap<PathBuf, Node>,
) -> Result<BTreeMap<PathBuf, (String, FileRole)>> {
    let mut public = BTreeMap::new();
    for seed in config.seeds.iter().cloned().chain(
        config
            .extras
            .iter()
            .filter(|extra| extra.kind == ExtraKind::Plugin)
            .map(|extra| Seed {
                path: extra.source.clone(),
                role: Some(FileRole::Plugin),
                destination: Some(extra.destination.clone()),
            }),
    ) {
        let source = resolve::canonical_file(&seed.path).map_err(changed_source)?;
        let metadata = &nodes
            .get(&source)
            .ok_or_else(|| changed_while_planning(&source))?
            .metadata;
        let role = seed.role.unwrap_or(metadata.role);
        if role != metadata.role
            && !(role == FileRole::Plugin && metadata.role == FileRole::Library)
        {
            return Err(invalid_config(format!(
                "seed role does not match native binary {}",
                seed.path.display()
            )));
        }
        let destination = seed.destination.clone().map_or_else(
            || basename(&seed.path).map(|name| in_dir(role_dir(config, role), &name)),
            Ok,
        )?;
        validate_relative_path(&destination, false)?;
        if let Some(previous) = public.insert(source, (destination.clone(), role))
            && previous != (destination.clone(), role)
        {
            return Err(invalid_config(format!(
                "conflicting public seed destinations: {} and {destination}",
                previous.0
            )));
        }
    }
    Ok(public)
}

/// Require a flat filename that the policy does not reserve for the system.
fn stageable_name(config: &Config, name: &str) -> Result<()> {
    flat_name(name)?;
    if let Some(rule) = config.policy.excluded(config.target, name)? {
        return Err(Error::of(
            ErrorKind::PolicyViolation,
            format!("cannot stage system-library destination {name} ({rule})"),
        ));
    }
    Ok(())
}

/// Name every discovered file, renaming only internal libraries.
fn assign_destinations(
    config: &Config,
    nodes: &BTreeMap<PathBuf, Node>,
    public: &BTreeMap<PathBuf, (String, FileRole)>,
) -> Result<BTreeMap<PathBuf, Placement>> {
    let mut placements = BTreeMap::new();
    for (source, node) in nodes {
        let mut name = if let Some((destination, _)) = public.get(source) {
            leaf(destination).to_owned()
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
        stageable_name(config, &name)?;
        let digest = sha256(source).map_err(changed_source)?;
        if !public.contains_key(source) && renameable(config, &node.metadata, &name)? {
            let suffix = match config.rename.mode {
                RenameMode::None => None,
                RenameMode::Suffix => config.rename.suffix.clone(),
                RenameMode::Hash => Some(format!("-{}", &digest[..16])),
            };
            if let Some(suffix) = suffix {
                name = suffixed_name(config.target.format(), &name, &suffix);
                stageable_name(config, &name)?;
            }
        }
        let (destination, role) = public.get(source).cloned().unwrap_or_else(|| {
            (
                in_dir(role_dir(config, node.metadata.role), &name),
                node.metadata.role,
            )
        });
        if config.target.format() == BinaryFormat::Pe
            && parent_dir(&destination) != config.layout.library_dir
        {
            return Err(invalid_config(
                "PE native destinations must share one flat loading directory",
            ));
        }
        placements.insert(
            source.clone(),
            Placement {
                destination,
                sha256: digest,
                role,
            },
        );
    }
    Ok(placements)
}

fn plan_natives(
    config: &Config,
    nodes: &BTreeMap<PathBuf, Node>,
    placements: &BTreeMap<PathBuf, Placement>,
    warnings: &mut Vec<Diagnostic>,
) -> Result<Vec<PlannedFile>> {
    nodes
        .iter()
        .map(|(source, node)| plan_native(config, source, node, placements, warnings))
        .collect::<Result<_>>()
        .map_err(|e| deleted_input(e.or_kind(ErrorKind::UnsupportedInput)))
}

/// Decide every edit, import resolution and signing action for one file.
fn plan_native(
    config: &Config,
    source: &Path,
    node: &Node,
    placements: &BTreeMap<PathBuf, Placement>,
    warnings: &mut Vec<Diagnostic>,
) -> Result<PlannedFile> {
    let placement = placement(placements, source)?;
    let metadata = &node.metadata;
    let mut edits = Edits {
        self_identity: identity_edit(config, source, metadata, &placement.destination)?,
        lookup_paths: lookup_path_edit(config, node, &placement.destination, placements)?,
        select_slice: metadata.fat_input.then_some(metadata.architecture),
        ..Edits::default()
    };
    let imports = plan_imports(config, source, node, placements, &mut edits, warnings)?;
    check_edits(config, source, metadata, &mut edits)?;
    let (sign, replaces_macho_signature) =
        plan_signing(config, source, metadata, &edits, warnings)?;
    Ok(PlannedFile {
        source: source.to_path_buf(),
        sha256: placement.sha256.clone(),
        destination: placement.destination.clone(),
        kind: FileKind::Native,
        role: placement.role,
        imports,
        edits,
        sign,
        replaces_macho_signature,
    })
}

fn identity_edit(
    config: &Config,
    source: &Path,
    metadata: &BinaryMetadata,
    destination: &str,
) -> Result<Option<String>> {
    let identity = reference_name(config, destination, destination);
    let changed = metadata.role == FileRole::Library
        && (metadata.format == BinaryFormat::Elf || metadata.self_identity.is_some())
        && metadata.self_identity.as_ref() != Some(&identity)
        // PE's export-directory Name is not used by the loader. Keep
        // the existing value unless this file is actually being renamed.
        && !(metadata.format == BinaryFormat::Pe
            && (basename(source)?.eq_ignore_ascii_case(leaf(destination))
                || metadata.self_identity.as_ref()
                    .is_some_and(|s| s.eq_ignore_ascii_case(leaf(destination)))));
    Ok(changed.then_some(identity))
}

/// Search paths from the importer to its bundled dependencies, if they change.
fn lookup_path_edit(
    config: &Config,
    node: &Node,
    destination: &str,
    placements: &BTreeMap<PathBuf, Placement>,
) -> Result<Option<Vec<String>>> {
    let metadata = &node.metadata;
    let token = match metadata.format {
        BinaryFormat::Elf => "$ORIGIN",
        BinaryFormat::MachO => "@loader_path",
        BinaryFormat::Pe => return Ok(None),
    };
    let mut paths = Vec::new();
    if !config.omits_search_path(metadata.role)
        && (metadata.format == BinaryFormat::Elf
            || config.layout.macho_identity_style == MachoIdentityStyle::Rpath)
    {
        for (_, edge) in &node.edges {
            let path = match edge {
                Edge::Bundled(dependency) => {
                    let dependency = placement(placements, dependency)?;
                    lookup_path(token, destination, &dependency.destination)
                }
                Edge::MissingWeak(_) => token.to_owned(),
                Edge::System(_) => continue,
            };
            push_unique(&mut paths, path);
        }
        if paths.is_empty() {
            paths.push(token.to_owned());
        }
    }
    let changed = if metadata.format == BinaryFormat::Elf {
        let wanted = (!paths.is_empty()).then_some(&paths);
        !metadata.rpath.is_empty() || metadata.runpath.as_ref() != wanted
    } else {
        metadata.rpath != paths
    };
    Ok(changed.then_some(paths))
}

/// Refuse a program reference that goes through a parent folder, such as
/// `@loader_path/../lib/NAME`. It leads outside the application if the program is
/// copied, just as a search path would. Absolute paths do not move with the program.
pub(crate) fn refuse_parent_reference(reference: &str) -> Result<()> {
    if !reference.starts_with('/') && reference.split('/').any(|part| part == "..") {
        return Err(invalid_config(
            "program refers to a library through a parent folder, which omit_executable_search_path does not allow; set macho_identity_style = \"rpath\"",
        ));
    }
    Ok(())
}

/// Without a search path, programs find only libraries in the library folder,
/// which their caller must supply, or at a fixed path below their own folder.
fn check_omitted_search_paths(config: &Config, files: &[PlannedFile]) -> Result<()> {
    for file in files
        .iter()
        .filter(|file| config.omits_search_path(file.role))
    {
        for import in &file.imports {
            let (reference, result) = match &import.resolution {
                DependencyResolution::Bundled { destination } => {
                    let reference = reference_name(config, &file.destination, destination);
                    let result = if !reference.starts_with("@loader_path/")
                        && parent_dir(destination) != config.layout.library_dir
                    {
                        Err(invalid_config(format!(
                            "omit_executable_search_path requires the libraries of a program in library_dir ({}), not {destination}",
                            config.layout.library_dir
                        )))
                    } else {
                        refuse_parent_reference(&reference)
                    };
                    (reference, result)
                }
                DependencyResolution::System { .. } => {
                    (import.name.clone(), refuse_parent_reference(&import.name))
                }
                // Rewritten to the program's own folder.
                DependencyResolution::MissingWeak { .. } => continue,
            };
            result.map_err(|e| resolve::contextual(e, config, &file.source, Some(&reference)))?;
        }
    }
    Ok(())
}

fn push_unique<T: PartialEq>(items: &mut Vec<T>, item: T) {
    if !items.contains(&item) {
        items.push(item);
    }
}

/// Record each import's resolution and add the edits that point it there.
fn plan_imports(
    config: &Config,
    source: &Path,
    node: &Node,
    placements: &BTreeMap<PathBuf, Placement>,
    edits: &mut Edits,
    warnings: &mut Vec<Diagnostic>,
) -> Result<Vec<ResolvedImport>> {
    let destination = &placement(placements, source)?.destination;
    let mut imports = Vec::new();
    for (import, edge) in &node.edges {
        let resolution = match edge {
            Edge::System(rule) => DependencyResolution::System { rule: rule.clone() },
            Edge::MissingWeak(reason) => {
                let name = import.name.rsplit('/').next().unwrap_or(&import.name);
                flat_name(name)?;
                if placements.values().any(|placement| {
                    config.target.destination_key(leaf(&placement.destination))
                        == config.target.destination_key(name)
                }) {
                    return Err(resolve::contextual(
                        Error::of(
                            ErrorKind::Conflict,
                            "unresolved weak dependency would collide with a bundled filename",
                        ),
                        config,
                        source,
                        Some(&import.name),
                    ));
                }
                let new_name =
                    reference_name(config, destination, &in_dir(parent_dir(destination), name));
                if import.name != new_name {
                    push_unique(
                        &mut edits.imports,
                        ImportRename {
                            old_name: import.name.clone(),
                            new_name,
                            kind: import.kind,
                        },
                    );
                }
                warnings.push(warning(config, source, Some(&import.name), reason));
                DependencyResolution::MissingWeak {
                    reason: reason.clone(),
                }
            }
            Edge::Bundled(dependency) => {
                let dependency_destination = &placement(placements, dependency)?.destination;
                let new_name = reference_name(config, destination, dependency_destination);
                if import.name != new_name
                    && !(node.metadata.format == BinaryFormat::Pe
                        && import.name.eq_ignore_ascii_case(&new_name))
                {
                    push_unique(
                        &mut edits.imports,
                        ImportRename {
                            old_name: import.name.clone(),
                            new_name: new_name.clone(),
                            kind: import.kind,
                        },
                    );
                    if !import.version_requirements.is_empty() {
                        push_unique(
                            &mut edits.version_dependencies,
                            VersionDependencyChange {
                                old_name: import.name.clone(),
                                new_name,
                            },
                        );
                    }
                }
                DependencyResolution::Bundled {
                    destination: dependency_destination.clone(),
                }
            }
        };
        imports.push(ResolvedImport {
            name: import.name.clone(),
            kind: import.kind,
            resolution,
        });
    }
    Ok(imports)
}

/// Check that the edits are possible. For PE, also require consent to drop a
/// signature and record the editing method.
fn check_edits(
    config: &Config,
    source: &Path,
    metadata: &BinaryMetadata,
    edits: &mut Edits,
) -> Result<()> {
    if metadata.format != BinaryFormat::Pe {
        return LiefBackend.check_capability(source, config.target, edits);
    }
    if *edits != Edits::default() && metadata.signature == SignatureState::Present {
        if !config.allow_pe_signature_loss {
            return Err(resolve::contextual(
                Error::of(
                    ErrorKind::ConsentRequired,
                    "PE signature-loss consent required for edit",
                ),
                config,
                source,
                None,
            ));
        }
        edits.remove_pe_signature = true;
    }
    (edits.pe_backend, edits.pe_fallback_reason) = crate::pe_edit::backend(
        source,
        &crate::backend::parse_pe(source, config.target)?,
        edits,
    )
    .map_err(|e| {
        resolve::contextual(e.or_kind(ErrorKind::UnsupportedEdit), config, source, None)
    })?;
    Ok(())
}

/// Whether to sign ad hoc, and whether that replaces a significant signature.
fn plan_signing(
    config: &Config,
    source: &Path,
    metadata: &BinaryMetadata,
    edits: &Edits,
    warnings: &mut Vec<Diagnostic>,
) -> Result<(bool, bool)> {
    let sign = metadata.requires_signing(edits);
    let replaces_macho_signature = sign && crate::sign::loses_significant_signature(source)?;
    if replaces_macho_signature {
        if !config.allow_macho_signature_loss {
            return Err(resolve::contextual(
                Error::of(
                    ErrorKind::ConsentRequired,
                    "Mach-O signature-loss consent required for edit",
                ),
                config,
                source,
                None,
            ));
        }
        warnings.push(warning(
            config,
            source,
            None,
            "Mach-O signature and entitlements will be replaced with an ad-hoc signature",
        ));
    }
    if sign && metadata.signature == SignatureState::Invalid {
        warnings.push(warning(
            config,
            source,
            None,
            format!(
                "invalid Mach-O signature will be replaced with an ad-hoc signature: {}",
                metadata
                    .signature_error
                    .as_deref()
                    .unwrap_or("verification failed")
            ),
        ));
    }
    Ok((sign, replaces_macho_signature))
}

fn warning(
    config: &Config,
    source: &Path,
    dependency: Option<&str>,
    message: impl Into<String>,
) -> Diagnostic {
    let mut diagnostic =
        resolve::contextual(Error::new(message), config, source, dependency).into_diagnostic();
    diagnostic.severity = Severity::Warning;
    diagnostic
}

fn plan_data(config: &Config, files: &mut Vec<PlannedFile>) -> Result<()> {
    for extra in &config.extras {
        if extra.kind == ExtraKind::Data {
            let source = resolve::canonical_file(&extra.source).map_err(changed_source)?;
            crate::backend::validate_data(&source)?;
            files.push(PlannedFile {
                sha256: sha256(&source).map_err(changed_source)?,
                source,
                destination: extra.destination.clone(),
                kind: FileKind::Data,
                role: FileRole::Data,
                imports: Vec::new(),
                edits: Edits::default(),
                sign: false,
                replaces_macho_signature: false,
            });
        }
    }
    Ok(())
}

impl Plan {
    /// Save the reviewed plan to a new file outside the sources and output.
    ///
    /// The file must not exist and its parent must. It must be outside the output,
    /// the input roots and the source directories.
    ///
    /// # Errors
    ///
    /// Fails when these rules are broken, or the plan cannot be serialized or
    /// written.
    pub fn save(&self, path: &Path) -> Result<()> {
        let json = self.to_json()?;
        let path = absent_path(path)?;
        if overlaps(&path, &self.output_root) {
            return Err(Error::of(
                ErrorKind::InvalidOutput,
                "plan file must be outside the output directory",
            ));
        }
        protect_sources(
            &self.config,
            &path,
            self.files.iter().map(|f| f.source.clone()),
            false,
        )
        .map_err(changed_source)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Target,
        config::{ConfigPatch, Preset},
    };

    struct Discovered {
        _temp: tempfile::TempDir,
        input: PathBuf,
        config: Config,
        nodes: BTreeMap<PathBuf, Node>,
    }

    impl Discovered {
        fn new() -> Self {
            let temp = tempfile::tempdir().unwrap();
            let input = temp.path().canonicalize().unwrap().join("input");
            fs::create_dir(&input).unwrap();
            let fixtures =
                Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/binaries/linux-x64");
            for entry in fs::read_dir(fixtures).unwrap() {
                let entry = entry.unwrap();
                fs::copy(entry.path(), input.join(entry.file_name())).unwrap();
            }
            let overrides = ConfigPatch {
                target: Some(Target::LinuxX64),
                output: Some("bundle".into()),
                search_roots: Some(vec![input.clone()]),
                seeds: Some(vec![Seed {
                    path: input.join("liba.so"),
                    role: None,
                    destination: None,
                }]),
                ..Default::default()
            };
            let preset = Preset::flat().unwrap();
            let config = Config::merge(&preset, None, overrides, input.parent().unwrap()).unwrap();
            let nodes = resolve::discover(&config, &mut Vec::new()).unwrap();
            assert_eq!(nodes.len(), 3);
            Self {
                _temp: temp,
                input,
                config,
                nodes,
            }
        }

        fn delete(&self, name: &str) {
            fs::remove_file(self.input.join(name)).unwrap();
        }

        fn placements(&self) -> Result<BTreeMap<PathBuf, Placement>> {
            let public = public_destinations(&self.config, &self.nodes)?;
            assign_destinations(&self.config, &self.nodes, &public)
        }

        fn natives(&self, placements: &BTreeMap<PathBuf, Placement>) -> Result<Vec<PlannedFile>> {
            plan_natives(&self.config, &self.nodes, placements, &mut Vec::new())
        }
    }

    #[track_caller]
    fn assert_changed<T>(result: Result<T>, name: &str) {
        let error = result.err().expect("the change must be noticed");
        assert_eq!(error.kind(), ErrorKind::ChangedInput, "{error}");
        assert!(error.to_string().contains(name), "{error}");
    }

    // A build that replaces a symlink while planning changes the canonical path of
    // a file, so the path is not among the discovered ones.
    #[test]
    fn seed_replaced_while_planning_is_an_error() {
        let mut found = Discovered::new();
        found.nodes.remove(&found.input.join("liba.so")).unwrap();
        assert_changed(found.placements(), "liba.so");
    }

    #[test]
    fn dependency_replaced_while_planning_is_an_error() {
        let mut found = Discovered::new();
        found.nodes.remove(&found.input.join("libb.so.1")).unwrap();
        let placements = found.placements().unwrap();
        assert_changed(found.natives(&placements), "libb.so.1");
    }

    #[test]
    fn files_deleted_at_any_step_of_planning_are_changed_inputs() {
        let found = Discovered::new();
        found.delete("liba.so");
        let discovered = resolve::discover(&found.config, &mut Vec::new());
        assert_changed(discovered, "liba.so");
        assert_changed(public_destinations(&found.config, &found.nodes), "liba.so");

        let found = Discovered::new();
        found.delete("libb.so.1");
        assert_changed(found.placements(), "libb.so.1");
        let result = plan_discovered(found.config.clone(), &found.nodes, Vec::new());
        assert_changed(result, "libb.so.1");

        // The rename makes the planner read the file again.
        let mut found = Discovered::new();
        found.config.rename.mode = RenameMode::Hash;
        let placements = found.placements().unwrap();
        found.delete("libb.so.1");
        assert_changed(found.natives(&placements), "libb.so.1");

        let mut found = Discovered::new();
        let source = found.input.join("note.txt");
        found.config.extras.push(crate::config::Extra::new(
            source,
            ExtraKind::Data,
            "note.txt",
        ));
        assert_changed(plan_data(&found.config, &mut Vec::new()), "note.txt");
    }
}

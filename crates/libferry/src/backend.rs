//! Inspection and editing boundary for native binary formats.

use std::path::Path;

use crate::model::{BinaryMetadata, Edits, Result, Target};

pub trait EditingBackend {
    /// Inspect one requested target architecture without executing the input.
    fn inspect(&self, path: &Path, target: Target) -> Result<BinaryMetadata>;

    /// Check whether the recorded edits are representable for this input.
    fn check_capability(&self, path: &Path, target: Target, edits: &Edits) -> Result<()>;

    /// Edit a staged copy, re-parse it and verify the requested changes and
    /// retained architecture/import invariants before returning success.
    fn edit(&self, staged: &Path, target: Target, edits: &Edits) -> Result<()>;
}

use crate::model::{
    Abi, Architecture, BinaryFormat, Error, FileRole, Import, ImportKind, SignatureState,
    VersionDependencyChange,
};
use lief::{
    elf::{
        self,
        dynamic::{Entries, RunPath, SharedObject, Tag},
        header::{Arch, Class, ElfData, FileType, OsAbi},
    },
    generic::Symbol,
};
use std::{collections::BTreeSet, fs};

/// LIEF's ELF backend. Other object formats are enabled in later stories.
pub struct LiefBackend;

fn binary_error(path: &Path, target: Target, message: impl Into<String>) -> Error {
    let mut error = Error::new(message);
    error.0.binary = Some(path.to_path_buf());
    error.0.target = Some(target);
    error
}

fn parse(path: &Path, target: Target) -> Result<elf::Binary> {
    if target.format() != BinaryFormat::Elf {
        return Err(binary_error(
            path,
            target,
            "only ELF is supported by this backend yet",
        ));
    }
    if path.to_str().is_none() {
        return Err(binary_error(path, target, "LIEF requires a UTF-8 path"));
    }
    let metadata =
        fs::metadata(path).map_err(|e| binary_error(path, target, format!("read binary: {e}")))?;
    if !metadata.is_file() || metadata.len() < 64 {
        return Err(binary_error(path, target, "not a regular ELF binary"));
    }
    let binary = elf::Binary::parse(path)
        .ok_or_else(|| binary_error(path, target, "cannot parse ELF binary"))?;
    let header = binary.header();
    let expected_arch = match target.architecture() {
        Architecture::Arm64 => Arch::AARCH64,
        Architecture::X64 => Arch::X86_64,
    };
    if header.machine_type() != expected_arch
        || header.identity_class() != Class::ELF64
        || header.identity_data() != ElfData::LSB
        || !matches!(
            header.identity_os_abi(),
            OsAbi::SYSTEMV | OsAbi::GNU | OsAbi::LINUX
        )
        || binary.is_targeting_android()
        || !matches!(header.file_type(), FileType::EXEC | FileType::DYN)
    {
        return Err(binary_error(
            path,
            target,
            "ELF format, architecture or ABI incompatible with target",
        ));
    }
    if binary
        .segment_by_type(elf::segment::Type::DYNAMIC)
        .is_none()
        || binary.segments().any(|s| {
            s.file_offset()
                .checked_add(s.physical_size())
                .is_none_or(|end| end > metadata.len())
        })
    {
        return Err(binary_error(
            path,
            target,
            "malformed or non-dynamic ELF binary",
        ));
    }
    let interpreter = binary.interpreter();
    if !interpreter.is_empty() && interpreter != crate::config::linux_interpreter(target)? {
        return Err(binary_error(
            path,
            target,
            format!("unsupported GNU loader {interpreter:?}"),
        ));
    }
    drop(header);
    Ok(binary)
}

fn inspect_binary(binary: &elf::Binary, path: &Path, target: Target) -> Result<BinaryMetadata> {
    let mut imports = Vec::new();
    let mut self_identity = None;
    let mut rpath = Vec::new();
    let mut runpath = None;
    for entry in binary.dynamic_entries() {
        match entry {
            Entries::Library(library) => {
                let name = library.name();
                if name.is_empty() || name.contains("musl") || name == "libc.so" {
                    return Err(binary_error(
                        path,
                        target,
                        format!("unsupported ELF dependency {name:?}"),
                    ));
                }
                imports.push(Import {
                    name,
                    kind: ImportKind::Normal,
                    symbols: Vec::new(),
                    version_requirements: Vec::new(),
                });
            }
            Entries::SharedObject(soname) => {
                if self_identity.replace(soname.name()).is_some() {
                    return Err(binary_error(path, target, "multiple ELF SONAME entries"));
                }
            }
            Entries::Rpath(value) => {
                if !rpath.is_empty() {
                    return Err(binary_error(path, target, "multiple ELF RPATH entries"));
                }
                rpath = value.rpath().split(':').map(str::to_owned).collect();
            }
            Entries::RunPath(value) => {
                if runpath
                    .replace(value.runpath().split(':').map(str::to_owned).collect())
                    .is_some()
                {
                    return Err(binary_error(path, target, "multiple ELF RUNPATH entries"));
                }
            }
            Entries::Auxiliary(_) | Entries::Filter(_) => {
                return Err(binary_error(
                    path,
                    target,
                    "unsupported ELF auxiliary/filter loader mechanism",
                ));
            }
            _ => {}
        }
    }
    for requirement in binary.symbols_version_requirement() {
        let name = requirement.name();
        let versions: Vec<_> = requirement
            .auxiliary_symbols()
            .map(|aux| aux.name())
            .collect();
        let mut found = false;
        for import in imports.iter_mut().filter(|i| i.name == name) {
            import.version_requirements.extend(versions.iter().cloned());
            import.version_requirements.sort();
            found = true;
        }
        if !found {
            return Err(binary_error(
                path,
                target,
                format!("ELF version dependency {name:?} has no matching DT_NEEDED"),
            ));
        }
    }
    let mut imported_symbols: Vec<_> = binary
        .imported_symbols()
        .map(|symbol| {
            let version = symbol
                .symbol_version()
                .and_then(|v| v.symbol_version_auxiliary().map(|a| a.name()));
            match version {
                Some(version) => format!("{}@{version}", symbol.name()),
                None => symbol.name(),
            }
        })
        .collect();
    imported_symbols.sort();
    Ok(BinaryMetadata {
        format: BinaryFormat::Elf,
        architecture: target.architecture(),
        abi: Abi::Gnu,
        role: if !binary.interpreter().is_empty() || binary.header().file_type() == FileType::EXEC {
            FileRole::Executable
        } else {
            FileRole::Library
        },
        fat_input: false,
        imports,
        imported_symbols,
        self_identity,
        rpath,
        runpath,
        signature: SignatureState::NotApplicable,
    })
}

fn expected_metadata(mut metadata: BinaryMetadata, edits: &Edits) -> Result<BinaryMetadata> {
    if edits.select_slice.is_some() || edits.remove_pe_signature || edits.pe_backend.is_some() {
        return Err(Error::new("non-ELF edit requested"));
    }
    let mut changed = BTreeSet::new();
    for edit in &edits.imports {
        if !changed.insert((&edit.old_name, edit.kind))
            || edit.kind != ImportKind::Normal
            || edit.new_name.is_empty()
            || edit.new_name.contains('\0')
        {
            return Err(Error::new(format!(
                "invalid ELF import edit for {:?}",
                edit.old_name
            )));
        }
        if !metadata
            .imports
            .iter()
            .any(|i| i.name == edit.old_name && i.kind == edit.kind)
        {
            return Err(Error::new(format!(
                "ELF import {:?} does not exist",
                edit.old_name
            )));
        }
    }
    for change in &edits.version_dependencies {
        if !metadata
            .imports
            .iter()
            .any(|i| i.name == change.old_name && !i.version_requirements.is_empty())
        {
            return Err(Error::new(
                "ELF version-dependency edit has no matching version record",
            ));
        }
    }
    for import in &mut metadata.imports {
        if let Some(edit) = edits
            .imports
            .iter()
            .find(|e| e.old_name == import.name && e.kind == import.kind)
        {
            if !import.version_requirements.is_empty()
                && !edits
                    .version_dependencies
                    .iter()
                    .any(|e| e.old_name == import.name && e.new_name == edit.new_name)
            {
                return Err(Error::new(format!(
                    "missing version-dependency edit for {}",
                    import.name
                )));
            }
            import.name.clone_from(&edit.new_name);
        }
    }
    let mut versions = BTreeSet::new();
    for change in &edits.version_dependencies {
        if !versions.insert(&change.old_name)
            || !edits
                .imports
                .iter()
                .any(|e| e.old_name == change.old_name && e.new_name == change.new_name)
        {
            return Err(Error::new("unmatched ELF version-dependency edit"));
        }
    }
    if let Some(identity) = &edits.self_identity {
        crate::model::validate_relative_path(identity, false)?;
        if identity.contains('/') || metadata.role != FileRole::Library {
            return Err(Error::new("invalid ELF SONAME edit"));
        }
        metadata.self_identity = Some(identity.clone());
    }
    if let Some(paths) = &edits.lookup_paths {
        if paths
            .iter()
            .any(|p| p.is_empty() || p.contains([':', '\0']))
        {
            return Err(Error::new("invalid ELF RUNPATH edit"));
        }
        metadata.rpath.clear();
        metadata.runpath = (!paths.is_empty()).then(|| paths.clone());
    }
    Ok(metadata)
}

impl EditingBackend for LiefBackend {
    fn inspect(&self, path: &Path, target: Target) -> Result<BinaryMetadata> {
        inspect_binary(&parse(path, target)?, path, target)
    }

    fn check_capability(&self, path: &Path, target: Target, edits: &Edits) -> Result<()> {
        expected_metadata(self.inspect(path, target)?, edits)
            .map(|_| ())
            .map_err(|e| binary_error(path, target, e.to_string()))
    }

    fn edit(&self, staged: &Path, target: Target, edits: &Edits) -> Result<()> {
        let mut binary = parse(staged, target)?;
        let original = inspect_binary(&binary, staged, target)?;
        let mut expected = expected_metadata(original.clone(), edits)
            .map_err(|e| binary_error(staged, target, e.to_string()))?;
        if original == expected && edits.version_dependencies.is_empty() {
            return Ok(());
        }
        let exports = |binary: &elf::Binary| {
            let mut symbols: Vec<_> = binary.exported_symbols().map(|s| s.name()).collect();
            symbols.sort();
            symbols
        };
        let original_exports = exports(&binary);
        // Compare the actual verneed records rather than their projection
        // onto DT_NEEDED entries. Distinct aliases can become the same
        // dependency name, in which case that projection repeats versions.
        let version_records = |binary: &elf::Binary, changes: &[VersionDependencyChange]| {
            let mut records: Vec<_> = binary
                .symbols_version_requirement()
                .map(|requirement| {
                    let name = requirement.name();
                    let name = changes
                        .iter()
                        .find(|change| change.old_name == name)
                        .map(|change| change.new_name.clone())
                        .unwrap_or(name);
                    let mut auxiliary: Vec<_> = requirement
                        .auxiliary_symbols()
                        .map(|aux| (aux.name(), aux.hash(), aux.flags(), aux.other()))
                        .collect();
                    auxiliary.sort();
                    (name, requirement.version(), auxiliary)
                })
                .collect();
            records.sort();
            records
        };
        let expected_versions = version_records(&binary, &edits.version_dependencies);
        for entry in binary.dynamic_entries() {
            match entry {
                Entries::Library(mut library) => {
                    if let Some(rename) = edits
                        .imports
                        .iter()
                        .find(|edit| edit.old_name == library.name())
                    {
                        library.set_name(&rename.new_name);
                    }
                }
                Entries::SharedObject(mut entry) => {
                    if let Some(identity) = &edits.self_identity {
                        entry.set_name(identity);
                    }
                }
                _ => {}
            }
        }
        if original.self_identity.is_none()
            && let Some(identity) = &edits.self_identity
        {
            binary.add_dynamic_entry(&SharedObject::new(identity));
        }
        for mut requirement in binary.symbols_version_requirement() {
            if let Some(change) = edits
                .version_dependencies
                .iter()
                .find(|c| c.old_name == requirement.name())
            {
                requirement.set_name(&change.new_name);
            }
        }
        if let Some(paths) = &edits.lookup_paths {
            binary.remove_dynamic_entries_by_tag(Tag::RPATH);
            if paths.is_empty() {
                binary.remove_dynamic_entries_by_tag(Tag::RUNPATH);
            } else if let Some(Entries::RunPath(mut runpath)) =
                binary.dynamic_entry_by_tag(Tag::RUNPATH)
            {
                runpath.set_runpath(&paths.join(":"));
            } else {
                binary.add_dynamic_entry(&RunPath::new(&paths.join(":")));
            }
        }
        binary.write(staged);
        let reparsed = parse(staged, target)?;
        let mut actual = inspect_binary(&reparsed, staged, target)?;
        for import in expected.imports.iter_mut().chain(&mut actual.imports) {
            import.version_requirements.clear();
        }
        if expected != actual
            || version_records(&reparsed, &[]) != expected_versions
            || exports(&reparsed) != original_exports
        {
            return Err(binary_error(
                staged,
                target,
                "ELF write verification failed: planned changes or retained metadata differ after fresh parse",
            ));
        }
        Ok(())
    }
}

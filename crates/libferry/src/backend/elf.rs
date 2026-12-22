//! ELF inspection, editing and verification.

use super::{
    apply_import_edits, binary_error, binary_io_error, configure_lief_logging, in_binary,
    parse_error, validate_import_edits, write_lief_result,
};
use crate::{
    backend::{BinaryMetadata, Import, SignatureState},
    model::{
        Abi, Architecture, BinaryFormat, Edits, Error, ErrorKind, FileRole, ImportKind, Result,
        Target, VersionDependencyChange,
    },
};
use lief::{
    elf::{
        self,
        dynamic::{Entries, RunPath, SharedObject, Tag},
        header::{Arch, Class, ElfData, FileType, OsAbi},
    },
    generic::Symbol,
};
use std::{collections::BTreeSet, fs, path::Path};

pub(super) fn parse(path: &Path, target: Target) -> Result<elf::Binary> {
    configure_lief_logging();
    if path.to_str().is_none() {
        return Err(binary_error(path, target, "LIEF requires a UTF-8 path"));
    }
    let metadata =
        fs::metadata(path).map_err(|e| binary_io_error(path, target, "read binary: ", &e))?;
    if !metadata.is_file() || metadata.len() < 64 {
        return Err(binary_error(path, target, "not a regular ELF binary"));
    }
    let binary = elf::Binary::parse(path)
        .ok_or_else(|| parse_error(path, target, "cannot parse ELF binary"))?;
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

type LoadSegment = (u64, u64, u64, u64, u64);

fn load_segments(binary: &elf::Binary) -> Vec<LoadSegment> {
    binary
        .segments()
        .filter(|s| s.p_type() == elf::segment::Type::LOAD)
        .map(|s| {
            (
                s.file_offset(),
                s.virtual_address(),
                s.physical_size(),
                s.virtual_size(),
                s.alignment(),
            )
        })
        .collect()
}

fn minimum_load_alignment(segments: &[LoadSegment]) -> u64 {
    segments.iter().map(|segment| segment.4).min().unwrap_or(0)
}

fn valid_load_layout(segments: &[LoadSegment], minimum_alignment: u64) -> bool {
    for (index, &(offset, address, filesz, memsz, align)) in segments.iter().enumerate() {
        if align < minimum_alignment
            || (align > 1 && offset % align != address % align)
            || filesz > memsz
        {
            return false;
        }
        let Some(end) = address.checked_add(memsz) else {
            return false;
        };
        for &(_, other, _, other_size, _) in &segments[..index] {
            let Some(other_end) = other.checked_add(other_size) else {
                return false;
            };
            if memsz != 0 && other_size != 0 && address < other_end && other < end {
                return false;
            }
        }
    }
    true
}

pub(super) fn inspect_binary(
    binary: &elf::Binary,
    path: &Path,
    target: Target,
) -> Result<BinaryMetadata> {
    let mut imports = Vec::new();
    let mut self_identity = None;
    let mut rpath = Vec::new();
    let mut runpath = None;
    for entry in binary.dynamic_entries() {
        match entry {
            Entries::Library(library) => {
                let name = library.name();
                let basename = name.rsplit('/').next().unwrap_or(&name);
                let musl = (basename.starts_with("ld-musl-") || basename.starts_with("libc.musl-"))
                    && basename.ends_with(".so.1");
                if name.is_empty() || musl || name == "libc.so" {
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
        role: if binary.header().file_type() == FileType::DYN && self_identity.is_some() {
            FileRole::Library
        } else if !binary.interpreter().is_empty() || binary.header().file_type() == FileType::EXEC
        {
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
        signature_error: None,
    })
}

pub(super) fn expected_metadata(
    mut metadata: BinaryMetadata,
    edits: &Edits,
) -> Result<BinaryMetadata> {
    if edits.select_slice.is_some() || edits.remove_pe_signature || edits.pe_backend.is_some() {
        return Err(Error::new("non-ELF edit requested"));
    }
    validate_import_edits(&metadata, edits)?;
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
    for import in &metadata.imports {
        if let Some(edit) = edits
            .imports
            .iter()
            .find(|e| e.old_name == import.name && e.kind == import.kind)
            && !import.version_requirements.is_empty()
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
    apply_import_edits(&mut metadata, edits);
    if let Some(identity) = &edits.self_identity {
        crate::model::validate_relative_path(identity, false)
            .map_err(|e| e.with_kind(ErrorKind::UnsupportedEdit))?;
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

fn elf_name_hash(name: &str) -> u32 {
    let mut hash = 0u32;
    for byte in name.bytes() {
        hash = (hash << 4).wrapping_add(u32::from(byte));
        let high = hash & 0xf0000000;
        hash ^= high >> 24;
        hash &= !high;
    }
    hash
}

// LIEF 1.0 exposes verdef entries read-only in Rust. After its rebuild has
// installed the new SONAME in DT_STRTAB, point the VER_FLG_BASE auxiliary
// name at that exact string and update its hash. Other version names and
// their dependency graph stay intact.
fn patch_elf_version_base(path: &Path, binary: &elf::Binary, identity: &str) -> Result<bool> {
    use lief::elf::dynamic::DynamicEntry;
    use std::io::{Read, Seek, SeekFrom, Write};

    let Some(index) = binary
        .symbols_version_definition()
        .position(|d| d.flags() & 1 != 0)
    else {
        return Ok(false);
    };
    let tag = |tag| {
        binary
            .dynamic_entry_by_tag(tag)
            .map(|e| e.value())
            .ok_or_else(|| Error::new(format!("missing ELF dynamic entry {tag:?}")))
    };
    let mut address = tag(Tag::VERDEF)?;
    let soname = u32::try_from(tag(Tag::SONAME)?)
        .map_err(|_| Error::new("ELF SONAME offset exceeds 32 bits"))?;
    let offset = |address| {
        binary
            .virtual_address_to_offset(address)
            .map_err(|e| Error::new(format!("invalid ELF verdef address: {e:?}")))
    };
    let io = |e| crate::plan::io_error("patch ELF verdef base", path, e);
    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(io)?;
    // Elf64_Verdef uses 16- and 32-bit fields, and the supported targets
    // are little-endian. Follow vd_next rather than assuming base is first.
    for i in 0..=index {
        let at = offset(address)?;
        file.seek(SeekFrom::Start(at)).map_err(io)?;
        let mut header = [0u8; 20];
        file.read_exact(&mut header).map_err(io)?;
        let get = |i: usize| u32::from_le_bytes(header[i..i + 4].try_into().unwrap());
        if i == index {
            let flags = u16::from_le_bytes(header[2..4].try_into().unwrap());
            let ndx = u16::from_le_bytes(header[4..6].try_into().unwrap());
            let aux = get(12);
            if flags & 1 == 0 || ndx != 1 || aux < 20 {
                return Err(Error::new("malformed ELF base version definition"));
            }
            let aux_address = address
                .checked_add(u64::from(aux))
                .ok_or_else(|| Error::new("invalid ELF verdef auxiliary address"))?;
            let aux_at = offset(aux_address)?;
            let len = file.metadata().map_err(io)?.len();
            if aux_at.checked_add(8).is_none_or(|end| end > len) {
                return Err(Error::new(
                    "truncated ELF version definition auxiliary record",
                ));
            }
            file.seek(SeekFrom::Start(at + 8)).map_err(io)?;
            file.write_all(&elf_name_hash(identity).to_le_bytes())
                .map_err(io)?;
            file.seek(SeekFrom::Start(aux_at)).map_err(io)?;
            file.write_all(&soname.to_le_bytes()).map_err(io)?;
            return Ok(true);
        }
        let next = get(16);
        if next < 20 {
            return Err(Error::new("malformed ELF version definition chain"));
        }
        address = address
            .checked_add(u64::from(next))
            .ok_or_else(|| Error::new("invalid ELF verdef chain address"))?;
    }
    unreachable!("base definition index was examined")
}

pub(super) fn edit_elf(staged: &Path, target: Target, edits: &Edits) -> Result<()> {
    let mut binary = parse(staged, target)?;
    let original_alignment = minimum_load_alignment(&load_segments(&binary));
    let original = inspect_binary(&binary, staged, target)?;
    let mut expected =
        expected_metadata(original.clone(), edits).map_err(|e| in_binary(staged, target, &e))?;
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
    let definitions = |binary: &elf::Binary, identity: Option<&str>| {
        binary
            .symbols_version_definition()
            .map(|definition| {
                let mut names: Vec<_> = definition
                    .auxiliary_symbols()
                    .map(|aux| aux.name())
                    .collect();
                let mut hash = definition.hash();
                if definition.flags() & 1 != 0
                    && let Some(identity) = identity
                    && let Some(name) = names.first_mut()
                {
                    *name = identity.to_owned();
                    hash = elf_name_hash(identity);
                }
                (
                    definition.version(),
                    definition.flags(),
                    definition.ndx(),
                    hash,
                    names,
                )
            })
            .collect::<Vec<_>>()
    };
    let expected_definitions = definitions(&binary, edits.self_identity.as_deref());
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
    write_lief_result(staged, target, binary.write_to_bytes())?;
    let mut reparsed = parse(staged, target)?;
    if let Some(identity) = &edits.self_identity
        && patch_elf_version_base(staged, &reparsed, identity)?
    {
        reparsed = parse(staged, target)?;
    }
    if !valid_load_layout(&load_segments(&reparsed), original_alignment) {
        return Err(binary_error(
            staged,
            target,
            format!(
                "ELF write verification failed: invalid PT_LOAD layout in {}",
                staged.display()
            ),
        ));
    }
    let mut actual = inspect_binary(&reparsed, staged, target)?;
    for import in expected.imports.iter_mut().chain(&mut actual.imports) {
        import.version_requirements.clear();
    }
    if expected != actual
        || version_records(&reparsed, &[]) != expected_versions
        || definitions(&reparsed, None) != expected_definitions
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

#[cfg(test)]
mod load_layout_tests {
    use super::{minimum_load_alignment, valid_load_layout};

    #[test]
    fn verifies_load_segment_invariants() {
        let valid = [
            (0, 0x10000, 0x1000, 0x2000, 0x1000),
            (0x2000, 0x12000, 0x1000, 0x1000, 0x1000),
        ];
        assert!(valid_load_layout(&valid, 0x1000));
        let mixed = [
            (0, 0, 0x1000, 0x1000, 0x1000),
            (0x200000, 0x200000, 0x1000, 0x1000, 0x200000),
        ];
        assert_eq!(minimum_load_alignment(&mixed), 0x1000);
        assert!(valid_load_layout(&mixed, minimum_load_alignment(&mixed)));
        assert!(!valid_load_layout(&[(1, 0, 1, 1, 0x1000)], 0x1000));
        assert!(!valid_load_layout(&valid, 0x10000));
        assert!(!valid_load_layout(&[(0, 0, 2, 1, 0x1000)], 0x1000));
        assert!(!valid_load_layout(
            &[(0, 0, 1, 0x2000, 0x1000), (0x1000, 0x1000, 1, 1, 0x1000)],
            0x1000
        ));
        assert!(!valid_load_layout(&[(0, u64::MAX, 0, 1, 1)], 1));
    }
}

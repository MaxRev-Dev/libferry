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

/// LIEF-based static inspection and editing for all three formats.
pub struct LiefBackend;

// LIEF reports internal diagnostics directly to stderr. Libferry reports
// actionable errors through Result and re-parses edited files to verify them.
fn configure_lief_logging() {
    static LOGGING: std::sync::Once = std::sync::Once::new();
    LOGGING.call_once(lief::logging::disable);
}

/// Data mappings are for resources, not a way to bypass native verification.
/// LIEF identifies native files by their contents, independent of extension.
pub(crate) fn is_native_data(path: &Path) -> Result<bool> {
    configure_lief_logging();
    if path.to_str().is_none() {
        return Err(Error::new("LIEF requires a UTF-8 data path"));
    }
    Ok(matches!(
        lief::Binary::parse(path),
        Some(lief::Binary::ELF(_) | lief::Binary::PE(_) | lief::Binary::MachO(_))
    ))
}

pub(crate) fn validate_data(path: &Path) -> Result<()> {
    if is_native_data(path)? {
        return Err(Error::new(format!(
            "native binary must be a seed or plugin, not a data extra: {}",
            path.display()
        )));
    }
    Ok(())
}

fn binary_error(path: &Path, target: Target, message: impl Into<String>) -> Error {
    let mut error = Error::new(message);
    error.0.binary = Some(path.to_path_buf());
    error.0.target = Some(target);
    error
}

// LIEF's file-writing APIs return no status. Build the bytes explicitly
// and use Rust IO so a failed write is not misreported as a parse mismatch.
fn write_lief_result(path: &Path, target: Target, bytes: Vec<u8>) -> Result<()> {
    let format = match target.format() {
        BinaryFormat::Elf => "ELF",
        BinaryFormat::MachO => "Mach-O",
        BinaryFormat::Pe => "PE",
    };
    let error = |message: &str| binary_error(path, target, format!("write {format}: {message}"));
    if fs::metadata(path)
        .map_err(|e| error(&e.to_string()))?
        .permissions()
        .readonly()
    {
        return Err(error("staged file is read-only"));
    }
    if bytes.is_empty() {
        return Err(error("LIEF returned no output bytes"));
    }
    fs::write(path, bytes).map_err(|e| error(&e.to_string()))
}

fn parse(path: &Path, target: Target) -> Result<elf::Binary> {
    configure_lief_logging();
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

fn inspect_binary(binary: &elf::Binary, path: &Path, target: Target) -> Result<BinaryMetadata> {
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

fn expected_metadata(mut metadata: BinaryMetadata, edits: &Edits) -> Result<BinaryMetadata> {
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

impl EditingBackend for LiefBackend {
    fn inspect(&self, path: &Path, target: Target) -> Result<BinaryMetadata> {
        match target.format() {
            BinaryFormat::Elf => inspect_binary(&parse(path, target)?, path, target),
            BinaryFormat::Pe => inspect_pe(&parse_pe(path, target)?, path, target),
            BinaryFormat::MachO => {
                let (_owner, binary, fat) = parse_macho(path, target)?;
                inspect_macho(&binary, fat, path, target)
            }
        }
    }

    fn check_capability(&self, path: &Path, target: Target, edits: &Edits) -> Result<()> {
        if target.format() == BinaryFormat::Pe {
            return crate::pe_edit::capability(path, &parse_pe(path, target)?, edits)
                .map_err(|e| binary_error(path, target, e.to_string()));
        }
        if target.format() == BinaryFormat::MachO {
            return expected_macho(self.inspect(path, target)?, edits)
                .map(|_| ())
                .map_err(|e| binary_error(path, target, e.to_string()));
        }
        expected_metadata(self.inspect(path, target)?, edits)
            .map(|_| ())
            .map_err(|e| binary_error(path, target, e.to_string()))
    }

    fn edit(&self, staged: &Path, target: Target, edits: &Edits) -> Result<()> {
        match target.format() {
            BinaryFormat::Pe => {
                return edit_pe(staged, target, edits)
                    .map_err(|e| binary_error(staged, target, e.to_string()));
            }
            BinaryFormat::MachO => {
                return edit_macho(staged, target, edits)
                    .map_err(|e| binary_error(staged, target, e.to_string()));
            }
            BinaryFormat::Elf => {}
        }
        let mut binary = parse(staged, target)?;
        let original_alignment = minimum_load_alignment(&load_segments(&binary));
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
}

use crate::{SigningBackend, sign::AppleSigner};
use lief::{
    macho::{
        self,
        commands::{Command, Commands, LoadCommandTypes, RPath},
    },
    pe,
};

pub(crate) fn parse_pe(path: &Path, target: Target) -> Result<pe::Binary> {
    configure_lief_logging();
    if path.to_str().is_none() {
        return Err(binary_error(path, target, "LIEF requires a UTF-8 path"));
    }
    let binary = pe::Binary::parse(path)
        .ok_or_else(|| binary_error(path, target, "cannot parse PE binary"))?;
    if binary.header().machine() != pe::headers::MachineType::AMD64
        || binary.optional_header().magic() != 0x20b
        || !binary
            .header()
            .characteristics()
            .contains(pe::headers::Characteristics::EXECUTABLE_IMAGE)
    {
        return Err(binary_error(
            path,
            target,
            "incompatible PE architecture or format",
        ));
    }
    let len = fs::metadata(path)
        .map_err(|e| binary_error(path, target, e.to_string()))?
        .len();
    if binary
        .sections()
        .any(|s| u64::from(s.pointerto_raw_data()) + u64::from(s.sizeof_raw_data()) > len)
    {
        return Err(binary_error(path, target, "truncated PE section"));
    }
    if binary
        .data_directory_by_type(pe::data_directory::Type::CLR_RUNTIME_HEADER)
        .is_some_and(|d| d.size() != 0)
    {
        return Err(binary_error(
            path,
            target,
            "managed PE images are unsupported",
        ));
    }
    Ok(binary)
}

fn pe_import_symbol(
    is_ordinal: bool,
    ordinal: impl FnOnce() -> u16,
    name: impl FnOnce() -> String,
) -> String {
    if is_ordinal {
        format!("#{}", ordinal())
    } else {
        name()
    }
}

fn inspect_pe(binary: &pe::Binary, path: &Path, target: Target) -> Result<BinaryMetadata> {
    let mut imports = Vec::new();
    for i in binary.imports() {
        imports.push(Import {
            name: i.name(),
            kind: ImportKind::Normal,
            symbols: i
                .entries()
                .map(|s| pe_import_symbol(s.is_ordinal(), || s.ordinal(), || s.name()))
                .collect(),
            version_requirements: vec![],
        });
    }
    for i in binary.delay_imports() {
        imports.push(Import {
            name: i.name(),
            kind: ImportKind::Delay,
            symbols: i
                .entries()
                .map(|s| pe_import_symbol(s.is_ordinal(), || s.ordinal(), || s.name()))
                .collect(),
            version_requirements: vec![],
        });
    }
    if let Some(export) = binary.export() {
        for entry in export.entries() {
            if let Some(forward) = entry.forward_info() {
                if forward.function.is_empty() {
                    return Err(binary_error(
                        path,
                        target,
                        "invalid empty PE forwarder symbol",
                    ));
                }
                imports.push(Import {
                    name: crate::pe_edit::forward_library(&forward.library)?,
                    kind: ImportKind::Forward,
                    symbols: vec![forward.function],
                    version_requirements: vec![],
                });
            }
        }
    }
    if imports.iter().any(|i| i.name.is_empty()) {
        return Err(binary_error(path, target, "invalid empty PE import name"));
    }
    let signature = if crate::pe_edit::has_certificate(binary) {
        SignatureState::Present
    } else {
        SignatureState::Absent
    };
    Ok(BinaryMetadata {
        format: BinaryFormat::Pe,
        architecture: Architecture::X64,
        abi: Abi::Windows,
        role: if binary
            .header()
            .characteristics()
            .contains(pe::headers::Characteristics::DLL)
        {
            FileRole::Library
        } else {
            FileRole::Executable
        },
        fat_input: false,
        imports,
        imported_symbols: vec![],
        self_identity: binary.export().map(|e| e.name()).filter(|n| !n.is_empty()),
        rpath: vec![],
        runpath: None,
        signature,
        signature_error: None,
    })
}

fn verify_pe(
    path: &Path,
    target: Target,
    expected: &BinaryMetadata,
    exports: &[(String, u16, u32)],
    iat: &[u64],
) -> Result<()> {
    let binary = parse_pe(path, target)?;
    let actual = inspect_pe(&binary, path, target)?;
    if &actual != expected
        || pe_exports(&binary) != exports
        || pe_iat(&binary) != iat
        || binary.optional_header().checksum() != binary.compute_checksum()
    {
        return Err(binary_error(
            path,
            target,
            format!(
                "PE write verification failed: imports, IAT, identity, exports or checksum differ (expected {:?}, actual {:?})",
                expected.self_identity, actual.self_identity
            ),
        ));
    }
    Ok(())
}

fn pe_iat(binary: &pe::Binary) -> Vec<u64> {
    binary
        .imports()
        .flat_map(|i| i.entries().map(|s| s.iat_address()).collect::<Vec<_>>())
        .collect()
}

fn pe_exports(binary: &pe::Binary) -> Vec<(String, u16, u32)> {
    let mut result: Vec<_> = binary
        .export()
        .into_iter()
        .flat_map(|e| {
            e.entries()
                .map(|s| {
                    (
                        s.name(),
                        s.ordinal(),
                        if s.is_forwarded() {
                            0
                        } else {
                            s.function_rva()
                        },
                    )
                })
                .collect::<Vec<_>>()
        })
        .collect();
    result.sort();
    result
}

fn edit_pe(path: &Path, target: Target, edits: &Edits) -> Result<()> {
    let bin = parse_pe(path, target)?;
    let original = inspect_pe(&bin, path, target)?;
    if edits == &Edits::default() {
        return Ok(());
    }
    let exports = pe_exports(&bin);
    let iat = pe_iat(&bin);
    let mut expected = original.clone();
    // The name-only editor applies every edit whenever possible. The
    // recorded LIEF fallback applies fitting edits first and rebuilds only
    // the remaining long names after verifying the intermediate image.
    crate::pe_edit::patch(path, &bin, edits)?;
    if edits.pe_backend != Some(crate::model::PeEditBackend::LiefRebuild) {
        apply_name_edits(&mut expected, edits)?;
        if edits.remove_pe_signature {
            expected.signature = SignatureState::Absent;
        }
        return verify_pe(path, target, &expected, &exports, &iat);
    }
    let mut short = edits.clone();
    short
        .imports
        .retain(|e| e.new_name.len() <= e.old_name.len());
    short.self_identity = edits
        .self_identity
        .as_ref()
        .filter(|n| {
            original
                .self_identity
                .as_ref()
                .is_some_and(|o| n.len() <= o.len())
        })
        .cloned();
    apply_name_edits(&mut expected, &short)?;
    if edits.remove_pe_signature {
        expected.signature = SignatureState::Absent;
    }
    verify_pe(path, target, &expected, &exports, &iat)?;
    let mut bin = parse_pe(path, target)?;
    let mut long = edits.clone();
    long.imports.retain(|e| e.new_name.len() > e.old_name.len());
    if short.self_identity.is_some() {
        long.self_identity = None;
    }
    for mut i in bin.imports() {
        if let Some(e) = long
            .imports
            .iter()
            .find(|e| e.kind == ImportKind::Normal && e.old_name == i.name())
        {
            i.set_name(&e.new_name);
        }
    }
    if let Some(name) = &long.self_identity {
        bin.export()
            .ok_or_else(|| Error::new("missing PE export directory"))?
            .set_name(name);
    }
    let config = pe::builder::Config {
        imports: !long.imports.is_empty(),
        exports: long.self_identity.is_some(),
        resources: false,
        relocations: false,
        load_configuration: false,
        tls: false,
        debug: false,
        ..Default::default()
    };
    let mut bytes = bin.write_to_bytes_with_config(config);
    crate::pe_edit::checksum(&mut bytes)?;
    fs::write(path, bytes).map_err(|e| binary_error(path, target, e.to_string()))?;
    apply_name_edits(&mut expected, &long)?;
    verify_pe(path, target, &expected, &exports, &iat)?;
    Ok(())
}

fn validate_import_edits(metadata: &BinaryMetadata, edits: &Edits) -> Result<()> {
    let mut changed = BTreeSet::new();
    for edit in &edits.imports {
        if !changed.insert((&edit.old_name, edit.kind))
            || edit.new_name.is_empty()
            || edit.new_name.contains('\0')
            || !metadata
                .imports
                .iter()
                .any(|i| i.name == edit.old_name && i.kind == edit.kind)
        {
            return Err(Error::new(format!(
                "invalid import edit for {:?}",
                edit.old_name
            )));
        }
    }
    Ok(())
}

fn apply_import_edits(metadata: &mut BinaryMetadata, edits: &Edits) {
    for import in &mut metadata.imports {
        if let Some(edit) = edits
            .imports
            .iter()
            .find(|e| e.old_name == import.name && e.kind == import.kind)
        {
            import.name.clone_from(&edit.new_name);
        }
    }
}

fn apply_name_edits(metadata: &mut BinaryMetadata, edits: &Edits) -> Result<()> {
    validate_import_edits(metadata, edits)?;
    apply_import_edits(metadata, edits);
    if let Some(identity) = &edits.self_identity {
        if identity.is_empty() || identity.contains('\0') || metadata.self_identity.is_none() {
            return Err(Error::new("invalid binary identity edit"));
        }
        metadata.self_identity = Some(identity.clone());
    }
    Ok(())
}

fn parse_macho(path: &Path, target: Target) -> Result<(macho::FatBinary, macho::Binary, bool)> {
    configure_lief_logging();
    if path.to_str().is_none() {
        return Err(binary_error(path, target, "LIEF requires a UTF-8 path"));
    }
    let fat = macho::FatBinary::parse(path)
        .ok_or_else(|| binary_error(path, target, "cannot parse Mach-O"))?;
    let cpu = match target.architecture() {
        Architecture::X64 => macho::header::CpuType::X86_64,
        Architecture::Arm64 => macho::header::CpuType::ARM64,
    };
    let mut slices = fat
        .iter()
        .filter(|b| b.header().cpu_type() == cpu && b.header().is_64bit());
    let binary = slices
        .next()
        .ok_or_else(|| binary_error(path, target, "Mach-O architecture mismatch"))?;
    if slices.next().is_some() || !binary.is_macos() {
        return Err(binary_error(
            path,
            target,
            "ambiguous Mach-O architecture or non-macOS ABI",
        ));
    }
    let len = fs::metadata(path)
        .map_err(|e| binary_error(path, target, e.to_string()))?
        .len();
    if binary.segments().any(|s| {
        binary
            .fat_offset()
            .checked_add(s.file_offset())
            .and_then(|v| v.checked_add(s.file_size()))
            .is_none_or(|v| v > len)
    }) {
        return Err(binary_error(path, target, "truncated Mach-O segment"));
    }
    let is_fat = fat.nb_macho != 1 || binary_is_fat(path)?;
    Ok((fat, binary, is_fat))
}

fn binary_is_fat(path: &Path) -> Result<bool> {
    use std::io::Read;
    let mut magic = [0; 4];
    fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut magic))
        .map_err(|e| Error::new(format!("read Mach-O header: {e}")))?;
    Ok(matches!(
        magic,
        [0xca, 0xfe, 0xba, 0xbe]
            | [0xca, 0xfe, 0xba, 0xbf]
            | [0xbe, 0xba, 0xfe, 0xca]
            | [0xbf, 0xba, 0xfe, 0xca]
    ))
}

fn macho_kind(kind: LoadCommandTypes) -> Result<Option<ImportKind>> {
    match kind {
        LoadCommandTypes::IdDylib => Ok(None),
        LoadCommandTypes::LoadDylib => Ok(Some(ImportKind::Normal)),
        LoadCommandTypes::LoadWeakDylib => Ok(Some(ImportKind::Weak)),
        LoadCommandTypes::ReExportDylib => Ok(Some(ImportKind::ReExport)),
        LoadCommandTypes::LoadUpwardDylib => Ok(Some(ImportKind::Upward)),
        _ => Err(Error::new("unsupported Mach-O dylib load command")),
    }
}

fn inspect_macho(
    binary: &macho::Binary,
    fat: bool,
    path: &Path,
    target: Target,
) -> Result<BinaryMetadata> {
    let role = match binary.header().file_type() {
        macho::header::FileType::DYLIB | macho::header::FileType::BUNDLE => FileRole::Library,
        macho::header::FileType::EXECUTE => FileRole::Executable,
        _ => return Err(binary_error(path, target, "unsupported Mach-O file type")),
    };
    if binary.dyld_environment().is_some() || binary.encryption_info().is_some() {
        return Err(binary_error(
            path,
            target,
            "unsupported Mach-O loader environment or encryption",
        ));
    }
    let mut imports = Vec::new();
    let mut identity = None;
    for cmd in binary.commands() {
        if let Commands::Dylib(dylib) = cmd {
            if let Some(kind) = macho_kind(dylib.command_type())? {
                imports.push(Import {
                    name: dylib.name(),
                    kind,
                    symbols: vec![],
                    version_requirements: vec![],
                });
            } else if identity.replace(dylib.name()).is_some() {
                return Err(binary_error(path, target, "multiple Mach-O install IDs"));
            }
        }
    }
    if matches!(binary.header().file_type(), macho::header::FileType::DYLIB) && identity.is_none() {
        return Err(binary_error(
            path,
            target,
            "Mach-O dylib is missing its install ID",
        ));
    }
    let mut imported_symbols: Vec<_> = binary
        .symbols()
        .filter(|s| s.category() == macho::symbol::Category::UNDEFINED)
        .map(|s| format!("{}:{}", s.library_ordinal(), s.name()))
        .collect();
    imported_symbols.sort();
    let (signature, signature_error) = if binary.code_signature().is_none() {
        (SignatureState::Absent, None)
    } else if fat {
        (SignatureState::Present, None)
    } else {
        match AppleSigner.verify(path) {
            Ok(()) => (SignatureState::Valid, None),
            Err(error) => (SignatureState::Invalid, Some(error.0.message)),
        }
    };
    Ok(BinaryMetadata {
        format: BinaryFormat::MachO,
        architecture: target.architecture(),
        abi: Abi::Darwin,
        role,
        fat_input: fat,
        imports,
        imported_symbols,
        self_identity: identity,
        rpath: binary.rpaths().map(|r| r.path()).collect(),
        runpath: None,
        signature,
        signature_error,
    })
}

fn expected_macho(mut metadata: BinaryMetadata, edits: &Edits) -> Result<BinaryMetadata> {
    if edits.remove_pe_signature
        || edits.pe_backend.is_some()
        || !edits.version_dependencies.is_empty()
        || (metadata.fat_input != edits.select_slice.is_some())
        || edits
            .select_slice
            .is_some_and(|a| a != metadata.architecture)
    {
        return Err(Error::new("invalid Mach-O edit or slice selection"));
    }
    apply_name_edits(&mut metadata, edits)?;
    if let Some(paths) = &edits.lookup_paths {
        metadata.rpath.clone_from(paths);
    }
    metadata.fat_input = false;
    Ok(metadata)
}

fn edit_macho(path: &Path, target: Target, edits: &Edits) -> Result<()> {
    let (_owner, mut binary, fat) = parse_macho(path, target)?;
    let original = inspect_macho(&binary, fat, path, target)?;
    let mut expected = expected_macho(original.clone(), edits)?;
    if expected == original {
        return Ok(());
    }
    let exported = |b: &macho::Binary| {
        let mut names: Vec<_> = b.exported_symbols().map(|s| s.name()).collect();
        names.sort();
        names
    };
    let original_exports = exported(&binary);
    for cmd in binary.commands() {
        if let Commands::Dylib(mut dylib) = cmd {
            if let Some(kind) = macho_kind(dylib.command_type())? {
                if let Some(edit) = edits
                    .imports
                    .iter()
                    .find(|e| e.kind == kind && e.old_name == dylib.name())
                {
                    dylib.set_name(&edit.new_name);
                }
            } else if let Some(name) = &edits.self_identity {
                dylib.set_name(name);
            }
        }
    }
    if let Some(paths) = &edits.lookup_paths {
        binary.remove_commands_by_type(LoadCommandTypes::Rpath);
        for value in paths {
            binary
                .add_command(RPath::new(value))
                .ok_or_else(|| Error::new("cannot add Mach-O LC_RPATH"))?;
        }
    }
    write_lief_result(path, target, binary.write_to_bytes())?;
    let (_actual_owner, actual_binary, actual_fat) = parse_macho(path, target)?;
    // An unsigned image needs room for the 16-byte signature command.
    // A signed image already has that slot; preserve it for the signer.
    if actual_binary.code_signature().is_none() {
        let end = 32 + u64::from(actual_binary.header().sizeof_cmds());
        let first_section = actual_binary
            .sections()
            .filter_map(|s| {
                use lief::generic::Section;
                (s.offset() > 0 && s.size() > 0).then_some(s.offset())
            })
            .min()
            .unwrap_or(0);
        if first_section < end + 16 {
            return Err(binary_error(
                path,
                target,
                "insufficient Mach-O header padding for signature command",
            ));
        }
    }
    let actual = inspect_macho(&actual_binary, actual_fat, path, target)?;
    expected.signature = actual.signature;
    expected.signature_error = actual.signature_error.clone();
    if actual != expected || exported(&actual_binary) != original_exports {
        return Err(binary_error(
            path,
            target,
            "Mach-O write verification failed (metadata or exports differ)",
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

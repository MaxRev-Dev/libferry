//! Mach-O inspection, editing and verification.

use super::{
    apply_name_edits, binary_error, binary_io_error, configure_lief_logging, parse_error,
    write_lief_result,
};
use crate::{
    backend::{BinaryMetadata, Import, SignatureState},
    model::{Abi, Architecture, BinaryFormat, Edits, Error, FileRole, ImportKind, Result, Target},
    sign::{AppleSigner, SigningBackend},
};
use lief::{
    generic::Symbol,
    macho::{
        self,
        commands::{Command, Commands, LoadCommandTypes, RPath},
    },
};
use std::{ffi::CStr, fs, path::Path};

pub(super) fn parse_macho(
    path: &Path,
    target: Target,
) -> Result<(macho::FatBinary, macho::Binary, bool)> {
    configure_lief_logging();
    if path.to_str().is_none() {
        return Err(binary_error(path, target, "LIEF requires a UTF-8 path"));
    }
    let fat = macho::FatBinary::parse(path)
        .ok_or_else(|| parse_error(path, target, "cannot parse Mach-O"))?;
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
        .map_err(|e| binary_io_error(path, target, "", &e))?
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
        .map_err(|e| Error::io(format!("read Mach-O header: {e}"), &e))?;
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

pub(super) fn inspect_macho(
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
            Err(error) => (SignatureState::Invalid, Some(error.diagnostic.message)),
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

pub(super) fn expected_macho(
    mut metadata: BinaryMetadata,
    edits: &Edits,
) -> Result<BinaryMetadata> {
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

/// An `N_INDR` symbol, whose `n_value` is the string-table offset of the name
/// of the symbol it stands for.
#[derive(Debug, PartialEq, Eq)]
struct IndirectSymbol {
    name: Vec<u8>,
    target: Vec<u8>,
}

struct SymbolTable<'a> {
    /// File offset of the first `nlist_64` entry.
    offset: usize,
    entries: &'a [[u8; 16]],
    strings: &'a [u8],
}

impl<'a> SymbolTable<'a> {
    fn parse(bytes: &'a [u8], binary: &macho::Binary) -> Result<Self> {
        let Some(command) = binary.symbol_command() else {
            return Ok(Self {
                offset: 0,
                entries: &[],
                strings: &[],
            });
        };
        // Offsets in the command are relative to the start of the slice.
        let range = |offset: u32, size: u64| {
            let start = binary.fat_offset().checked_add(offset.into())?;
            let end = start.checked_add(size)?;
            Some(usize::try_from(start).ok()?..usize::try_from(end).ok()?)
        };
        let entries = range(
            command.symbol_offset(),
            u64::from(command.numberof_symbols()) * 16,
        );
        let strings = range(command.strings_offset(), command.strings_size().into());
        (|| {
            let entries = entries?;
            Some(Self {
                offset: entries.start,
                entries: bytes.get(entries)?.as_chunks().0,
                strings: bytes.get(strings?)?,
            })
        })()
        .ok_or_else(invalid_symbol_table)
    }

    fn string(&self, offset: u64) -> Result<&'a [u8]> {
        usize::try_from(offset)
            .ok()
            .and_then(|offset| self.strings.get(offset..))
            .and_then(|tail| CStr::from_bytes_until_nul(tail).ok())
            .map(CStr::to_bytes)
            .ok_or_else(invalid_symbol_table)
    }

    /// Index and entry of each indirect symbol, excluding debugging entries.
    fn indirect_entries(&self) -> impl Iterator<Item = (usize, &'a [u8; 16])> {
        const N_STAB: u8 = 0xe0;
        const N_TYPE: u8 = 0x0e;
        const N_INDR: u8 = 0x0a;
        self.entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| entry[4] & (N_STAB | N_TYPE) == N_INDR)
    }

    fn name(&self, entry: &[u8; 16]) -> Result<&'a [u8]> {
        self.string(u32::from_le_bytes(entry[..4].try_into().unwrap()).into())
    }

    fn indirect_symbols(&self) -> Result<Vec<IndirectSymbol>> {
        self.indirect_entries()
            .map(|(_, entry)| {
                let target = u64::from_le_bytes(entry[8..].try_into().unwrap());
                Ok(IndirectSymbol {
                    name: self.name(entry)?.to_vec(),
                    target: self.string(target)?.to_vec(),
                })
            })
            .collect()
    }
}

fn invalid_symbol_table() -> Error {
    Error::new("invalid Mach-O symbol table")
}

fn read_macho(path: &Path) -> Result<Vec<u8>> {
    fs::read(path).map_err(|e| crate::plan::io_error("read Mach-O", path, e))
}

/// LIEF 1.0 rebuilds the string table without updating the target offsets of
/// indirect symbols. Point each one at its original target name again.
fn repair_indirect_symbols(
    path: &Path,
    binary: &macho::Binary,
    original: &[IndirectSymbol],
) -> Result<()> {
    let mut bytes = read_macho(path)?;
    let table = SymbolTable::parse(&bytes, binary)?;
    let entries: Vec<_> = table.indirect_entries().collect();
    if entries.len() != original.len() {
        return Err(Error::new("Mach-O rewrite changed the indirect symbols"));
    }
    let mut patches = Vec::new();
    for ((index, entry), symbol) in entries.into_iter().zip(original) {
        if table.name(entry)? != symbol.name {
            return Err(Error::new("Mach-O rewrite changed the indirect symbols"));
        }
        let terminated = [symbol.target.as_slice(), &[0]].concat();
        let target = table
            .strings
            .windows(terminated.len())
            .position(|window| window == terminated)
            .ok_or_else(|| {
                Error::new(format!(
                    "cannot preserve Mach-O indirect symbol {:?} target {:?}: name missing from the rewritten string table",
                    String::from_utf8_lossy(&symbol.name),
                    String::from_utf8_lossy(&symbol.target)
                ))
            })?;
        patches.push((table.offset + index * 16 + 8, target as u64));
    }
    for (offset, target) in patches {
        bytes[offset..offset + 8].copy_from_slice(&target.to_le_bytes());
    }
    fs::write(path, bytes).map_err(|e| crate::plan::io_error("write Mach-O symbols", path, e))
}

pub(super) fn edit_macho(path: &Path, target: Target, edits: &Edits) -> Result<()> {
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
    let original_indirect = SymbolTable::parse(&read_macho(path)?, &binary)?.indirect_symbols()?;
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
    if !original_indirect.is_empty() {
        let (_owner, written, _) = parse_macho(path, target)?;
        repair_indirect_symbols(path, &written, &original_indirect)?;
    }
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
    let actual_indirect =
        SymbolTable::parse(&read_macho(path)?, &actual_binary)?.indirect_symbols()?;
    if actual != expected
        || exported(&actual_binary) != original_exports
        || actual_indirect != original_indirect
    {
        return Err(binary_error(
            path,
            target,
            "Mach-O write verification failed (metadata, exports or indirect symbols differ)",
        ));
    }
    Ok(())
}

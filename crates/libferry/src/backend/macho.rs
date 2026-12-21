//! Mach-O inspection, editing and verification.

use super::{apply_name_edits, binary_error, configure_lief_logging, write_lief_result};
use crate::{
    SigningBackend,
    model::{
        Abi, Architecture, BinaryFormat, BinaryMetadata, Edits, Error, FileRole, Import,
        ImportKind, Result, SignatureState, Target,
    },
    sign::AppleSigner,
};
use lief::{
    generic::Symbol,
    macho::{
        self,
        commands::{Command, Commands, LoadCommandTypes, RPath},
    },
};
use std::{fs, path::Path};

pub(super) fn parse_macho(
    path: &Path,
    target: Target,
) -> Result<(macho::FatBinary, macho::Binary, bool)> {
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

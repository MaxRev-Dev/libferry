//! PE inspection, editing and verification.

use super::{apply_name_edits, binary_error, binary_io_error, configure_lief_logging, parse_error};
use crate::{
    backend::{BinaryMetadata, Import, SignatureState},
    model::{Abi, Architecture, BinaryFormat, Edits, Error, FileRole, ImportKind, Result, Target},
};
use lief::{generic::Symbol, pe};
use std::{fs, path::Path};

pub(crate) fn parse_pe(path: &Path, target: Target) -> Result<pe::Binary> {
    configure_lief_logging();
    if path.to_str().is_none() {
        return Err(binary_error(path, target, "LIEF requires a UTF-8 path"));
    }
    let binary = pe::Binary::parse(path)
        .ok_or_else(|| parse_error(path, target, "cannot parse PE binary"))?;
    let machine = binary.header().machine();
    // ARM64EC images use the x64 machine type but do not run on x64 Windows.
    if machine == pe::headers::MachineType::AMD64 && crate::pe_edit::is_hybrid(&binary) {
        return Err(binary_error(
            path,
            target,
            "ARM64EC PE images are unsupported",
        ));
    }
    let expected = match target.architecture() {
        Architecture::X64 => pe::headers::MachineType::AMD64,
        Architecture::Arm64 => pe::headers::MachineType::ARM64,
    };
    if machine != expected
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
        .map_err(|e| binary_io_error(path, target, "", &e))?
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

pub(super) fn inspect_pe(
    binary: &pe::Binary,
    path: &Path,
    target: Target,
) -> Result<BinaryMetadata> {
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
        architecture: target.architecture(),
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

pub(super) fn edit_pe(path: &Path, target: Target, edits: &Edits) -> Result<()> {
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
    fs::write(path, bytes).map_err(|e| binary_io_error(path, target, "", &e))?;
    apply_name_edits(&mut expected, &long)?;
    verify_pe(path, target, &expected, &exports, &iat)?;
    Ok(())
}

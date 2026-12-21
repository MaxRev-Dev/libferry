//! Inspection and editing boundary for native binary formats.

mod elf;
mod macho;
mod pe;

use crate::model::{BinaryFormat, BinaryMetadata, Edits, Error, Result, Target};
use std::{collections::BTreeSet, fs, path::Path};

pub(crate) use pe::parse_pe;

/// Reads and rewrites native binaries.
///
/// [`LiefBackend`] is the implementation that [`plan`](crate::plan()),
/// [`apply`](crate::apply()) and [`check`](crate::check()) use. They do not
/// accept another one.
pub trait EditingBackend {
    /// Inspect one requested target architecture without executing the input.
    ///
    /// # Errors
    ///
    /// Fails when the file cannot be read or parsed, does not match the target, or
    /// uses an unsupported loader feature.
    fn inspect(&self, path: &Path, target: Target) -> Result<BinaryMetadata>;

    /// Check whether the recorded edits are representable for this input.
    ///
    /// Success does not guarantee that [`EditingBackend::edit`] succeeds.
    ///
    /// # Errors
    ///
    /// Fails when the edits do not fit the file or its format.
    fn check_capability(&self, path: &Path, target: Target, edits: &Edits) -> Result<()>;

    /// Edit a staged copy, re-parse it and verify the requested changes and
    /// retained architecture/import invariants before returning success.
    ///
    /// The file is changed in place, so pass a copy. It does not sign Mach-O files.
    ///
    /// # Errors
    ///
    /// Fails when the edit, the write or the verification fails. The file may then
    /// be partly modified.
    fn edit(&self, staged: &Path, target: Target, edits: &Edits) -> Result<()>;
}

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

impl EditingBackend for LiefBackend {
    fn inspect(&self, path: &Path, target: Target) -> Result<BinaryMetadata> {
        match target.format() {
            BinaryFormat::Elf => elf::inspect_binary(&elf::parse(path, target)?, path, target),
            BinaryFormat::Pe => pe::inspect_pe(&parse_pe(path, target)?, path, target),
            BinaryFormat::MachO => {
                let (_owner, binary, fat) = macho::parse_macho(path, target)?;
                macho::inspect_macho(&binary, fat, path, target)
            }
        }
    }

    fn check_capability(&self, path: &Path, target: Target, edits: &Edits) -> Result<()> {
        if target.format() == BinaryFormat::Pe {
            return crate::pe_edit::capability(path, &parse_pe(path, target)?, edits)
                .map_err(|e| binary_error(path, target, e.to_string()));
        }
        if target.format() == BinaryFormat::MachO {
            return macho::expected_macho(self.inspect(path, target)?, edits)
                .map(|_| ())
                .map_err(|e| binary_error(path, target, e.to_string()));
        }
        elf::expected_metadata(self.inspect(path, target)?, edits)
            .map(|_| ())
            .map_err(|e| binary_error(path, target, e.to_string()))
    }

    fn edit(&self, staged: &Path, target: Target, edits: &Edits) -> Result<()> {
        match target.format() {
            BinaryFormat::Elf => elf::edit_elf(staged, target, edits),
            BinaryFormat::Pe => pe::edit_pe(staged, target, edits)
                .map_err(|e| binary_error(staged, target, e.to_string())),
            BinaryFormat::MachO => macho::edit_macho(staged, target, edits)
                .map_err(|e| binary_error(staged, target, e.to_string())),
        }
    }
}

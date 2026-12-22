//! Inspection and editing boundary for native binary formats.

mod elf;
mod macho;
mod pe;

use crate::model::{
    Abi, Architecture, BinaryFormat, Edits, Error, ErrorKind, FileRole, ImportKind, Result, Target,
};
use std::{collections::BTreeSet, fs, path::Path};

pub(crate) use pe::parse_pe;

/// One dependency entry read from a binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Import {
    /// Name or load path exactly as stored in the binary.
    pub name: String,
    /// Loader mechanism of this entry.
    pub kind: ImportKind,
    /// PE only: imported names, or `#N` for ordinals. Empty for ELF and Mach-O.
    pub symbols: Vec<String>,
    /// ELF only: required symbol versions such as `GLIBC_2.17`.
    pub version_requirements: Vec<String>,
}

/// Code signature status found during inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignatureState {
    /// The format is not checked for signatures (ELF).
    NotApplicable,
    /// No signature.
    Absent,
    /// A signature exists but was not verified (PE, or a fat Mach-O input).
    Present,
    /// A thin Mach-O signature that passed verification.
    Valid,
    /// A thin Mach-O signature that failed verification.
    Invalid,
}

/// Metadata for one selected architecture, without LIEF types.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BinaryMetadata {
    /// Object file format.
    pub format: BinaryFormat,
    /// Architecture of the selected binary.
    pub architecture: Architecture,
    /// ABI of the selected binary.
    pub abi: Abi,
    /// Library or executable, from the selected binary's header.
    pub role: FileRole,
    /// True if the file is a Mach-O universal (fat) container.
    pub fat_input: bool,
    /// Dependency entries, including PE delay-load and forwarder entries.
    pub imports: Vec<Import>,
    /// Imported symbols that cannot be attributed to a particular dependency
    /// (for example, ELF undefined dynamic symbols).
    pub imported_symbols: Vec<String>,
    /// ELF SONAME, Mach-O install ID or PE export directory name.
    pub self_identity: Option<String>,
    /// ELF DT_RPATH or Mach-O LC_RPATH.
    pub rpath: Vec<String>,
    /// ELF DT_RUNPATH, distinguishing absence from an empty entry.
    pub runpath: Option<Vec<String>>,
    /// Code signature status.
    pub signature: SignatureState,
    /// Verification diagnostic when a Mach-O signature is invalid.
    pub signature_error: Option<String>,
}

impl BinaryMetadata {
    pub(crate) fn requires_signing(&self, edits: &Edits) -> bool {
        self.format == BinaryFormat::MachO
            && (edits != &Edits::default() || self.signature != SignatureState::Valid)
    }
}

/// Reads and rewrites native binaries.
pub(crate) trait EditingBackend {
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
pub(crate) struct LiefBackend;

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
        return Err(Error::of(
            ErrorKind::UnsupportedInput,
            "LIEF requires a UTF-8 data path",
        ));
    }
    Ok(matches!(
        lief::Binary::parse(path),
        Some(lief::Binary::ELF(_) | lief::Binary::PE(_) | lief::Binary::MachO(_))
    ))
}

pub(crate) fn validate_data(path: &Path) -> Result<()> {
    if is_native_data(path)? {
        return Err(Error::of(
            ErrorKind::InvalidConfig,
            format!(
                "native binary must be a seed or plugin, not a data extra: {}",
                path.display()
            ),
        ));
    }
    Ok(())
}

fn binary_error(path: &Path, target: Target, message: impl Into<String>) -> Error {
    let mut error = Error::new(message);
    error.diagnostic.binary = Some(path.to_path_buf());
    error.diagnostic.target = Some(target);
    error
}

/// Names the file in an error from code that does not know it, keeping the reason.
fn in_binary(path: &Path, target: Target, error: &Error) -> Error {
    binary_error(path, target, error.to_string()).because_of(error)
}

fn binary_io_error(path: &Path, target: Target, action: &str, error: &std::io::Error) -> Error {
    in_binary(path, target, &Error::io(format!("{action}{error}"), error))
}

/// LIEF does not say why it cannot parse a file. Find out if it can be read at all.
fn parse_error(path: &Path, target: Target, message: &str) -> Error {
    let error = binary_error(path, target, message);
    match fs::File::open(path) {
        Ok(_) => error,
        Err(cause) => error.because_of(&Error::io("", &cause)),
    }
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
    let io_error =
        |e: std::io::Error| binary_io_error(path, target, &format!("write {format}: "), &e);
    if fs::metadata(path)
        .map_err(io_error)?
        .permissions()
        .readonly()
    {
        return Err(error("staged file is read-only"));
    }
    if bytes.is_empty() {
        return Err(error("LIEF returned no output bytes"));
    }
    fs::write(path, bytes).map_err(io_error)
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
            BinaryFormat::Elf => elf::parse(path, target)
                .and_then(|binary| elf::inspect_binary(&binary, path, target)),
            BinaryFormat::Pe => {
                parse_pe(path, target).and_then(|binary| pe::inspect_pe(&binary, path, target))
            }
            BinaryFormat::MachO => macho::parse_macho(path, target)
                .and_then(|(_owner, binary, fat)| macho::inspect_macho(&binary, fat, path, target)),
        }
        .map_err(|e| e.or_kind(ErrorKind::UnsupportedInput))
    }

    fn check_capability(&self, path: &Path, target: Target, edits: &Edits) -> Result<()> {
        match target.format() {
            BinaryFormat::Pe => crate::pe_edit::capability(path, &parse_pe(path, target)?, edits),
            BinaryFormat::MachO => {
                macho::expected_macho(self.inspect(path, target)?, edits).map(|_| ())
            }
            BinaryFormat::Elf => {
                elf::expected_metadata(self.inspect(path, target)?, edits).map(|_| ())
            }
        }
        .map_err(|e| in_binary(path, target, &e.or_kind(ErrorKind::UnsupportedEdit)))
    }

    fn edit(&self, staged: &Path, target: Target, edits: &Edits) -> Result<()> {
        match target.format() {
            BinaryFormat::Elf => elf::edit_elf(staged, target, edits),
            BinaryFormat::Pe => {
                pe::edit_pe(staged, target, edits).map_err(|e| in_binary(staged, target, &e))
            }
            BinaryFormat::MachO => {
                macho::edit_macho(staged, target, edits).map_err(|e| in_binary(staged, target, &e))
            }
        }
        .map_err(|e| e.or_kind(ErrorKind::UnsupportedEdit))
    }
}

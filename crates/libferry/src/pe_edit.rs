//! Minimal fitting-name PE editor. Names are never allocated or relocated here.

use crate::{
    model::{Edits, Error, ImportKind, PeEditBackend, Result},
    plan::io_error,
};
use lief::pe::{self, data_directory::Type};
use std::{fs, path::Path};

fn malformed() -> Error {
    Error::new("invalid or truncated PE name/directory data")
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        bytes
            .get(offset..offset.checked_add(4).ok_or_else(malformed)?)
            .ok_or_else(malformed)?
            .try_into()
            .map_err(|_| malformed())?,
    ))
}

fn write_u32(bytes: &mut [u8], offset: usize, value: u32) -> Result<()> {
    bytes
        .get_mut(offset..offset.checked_add(4).ok_or_else(malformed)?)
        .ok_or_else(malformed)?
        .copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn optional(bytes: &[u8]) -> Result<usize> {
    let offset = read_u32(bytes, 0x3c)? as usize;
    if bytes.get(offset..offset + 4) != Some(b"PE\0\0") {
        return Err(malformed());
    }
    let offset = offset + 24;
    if bytes.get(offset..offset + 2) != Some(&[0x0b, 0x02]) {
        return Err(malformed());
    }
    Ok(offset)
}

/// Standard PE checksum: folded little-endian words, excluding the stored
/// checksum itself, plus the file length.
pub(crate) fn checksum(bytes: &mut [u8]) -> Result<()> {
    let at = optional(bytes)? + 64;
    write_u32(bytes, at, 0)?;
    let mut sum = 0u64;
    for word in bytes.chunks(2) {
        sum += u64::from(u16::from_le_bytes([word[0], *word.get(1).unwrap_or(&0)]));
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum = (sum & 0xffff) + (sum >> 16);
    let size = u32::try_from(bytes.len()).map_err(|_| malformed())?;
    write_u32(bytes, at, (sum as u32).wrapping_add(size))
}

fn name_offset(binary: &pe::Binary, rva: u32) -> Result<usize> {
    use lief::generic::Section;
    for section in binary.sections() {
        if let Some(delta) = u64::from(rva).checked_sub(section.virtual_address())
            && delta < u64::from(section.sizeof_raw_data())
        {
            return usize::try_from(u64::from(section.pointerto_raw_data()) + delta)
                .map_err(|_| malformed());
        }
    }
    Err(Error::new(format!("invalid PE name RVA {rva:#x}")))
}

fn name_patch(bytes: &mut [u8], binary: &pe::Binary, rva: u32, old: &str, new: &str) -> Result<()> {
    let offset = name_offset(binary, rva)?;
    let original = bytes
        .get_mut(offset..offset.checked_add(old.len() + 1).ok_or_else(malformed)?)
        .ok_or_else(malformed)?;
    if new.len() <= old.len()
        && original.get(..new.len()) == Some(new.as_bytes())
        && original[new.len()..].iter().all(|byte| *byte == 0)
    {
        // Some valid tables share the same name string between descriptors.
        return Ok(());
    }
    if original.get(..old.len()) != Some(old.as_bytes())
        || original[old.len()] != 0
        || new.len() > old.len()
    {
        return Err(Error::new(format!(
            "PE name at RVA {rva:#x} offset {offset:#x} differs from parsed {old:?}: {original:?}"
        )));
    }
    original.fill(0);
    original[..new.len()].copy_from_slice(new.as_bytes());
    Ok(())
}

pub(crate) fn backend(edits: &Edits, identity: Option<&str>) -> Result<Option<PeEditBackend>> {
    if edits.imports.is_empty() && edits.self_identity.is_none() && !edits.remove_pe_signature {
        return Ok(None);
    }
    if edits
        .imports
        .iter()
        .any(|e| e.kind == ImportKind::Delay && e.new_name.len() > e.old_name.len())
    {
        return Err(Error::new(
            "longer PE delay import names are unsupported by the LIEF fallback",
        ));
    }
    let long = edits
        .imports
        .iter()
        .any(|e| e.new_name.len() > e.old_name.len())
        || edits
            .self_identity
            .as_ref()
            .is_some_and(|name| identity.is_some_and(|old| name.len() > old.len()));
    Ok(Some(if long {
        PeEditBackend::LiefRebuild
    } else {
        PeEditBackend::InPlace
    }))
}

pub(crate) fn capability(path: &Path, binary: &pe::Binary, edits: &Edits) -> Result<()> {
    if edits.select_slice.is_some()
        || edits.lookup_paths.is_some()
        || !edits.version_dependencies.is_empty()
    {
        return Err(Error::new("non-PE edit requested"));
    }
    let signed = binary
        .cert_dir()
        .is_some_and(|d| d.size() != 0 || d.rva() != 0);
    let identity = binary.export().map(|e| e.name());
    if backend(edits, identity.as_deref())? != edits.pe_backend {
        return Err(Error::new(
            "recorded PE edit backend does not match required edits",
        ));
    }
    if edits.pe_backend.is_none() {
        return Ok(());
    }
    if signed != edits.remove_pe_signature {
        return Err(Error::new(format!(
            "PE signature-loss consent required (or unexpected removal): {}",
            path.display()
        )));
    }
    if binary
        .data_directory_by_type(Type::BOUND_IMPORT)
        .is_some_and(|d| d.size() != 0)
    {
        return Err(Error::new("bound PE imports are unsupported for editing"));
    }
    let mut seen = std::collections::BTreeSet::new();
    for e in &edits.imports {
        crate::plan::flat_name(&e.new_name)?;
        if !e.new_name.is_ascii()
            || !seen.insert((&e.old_name, e.kind))
            || !match e.kind {
                ImportKind::Normal => binary.imports().any(|i| i.name() == e.old_name),
                ImportKind::Delay => binary.delay_imports().any(|i| {
                    i.name() == e.old_name
                        && i.attribute() == 1
                        && i.timestamp() == 0
                        && i.biat() == 0
                }),
                _ => false,
            }
        {
            return Err(Error::new(format!(
                "unsupported PE import edit: {}",
                e.old_name
            )));
        }
    }
    if let Some(name) = &edits.self_identity {
        crate::plan::flat_name(name)?;
        if identity.is_none() || !name.is_ascii() {
            return Err(Error::new("unsupported PE export identity edit"));
        }
    }
    Ok(())
}

pub(crate) fn patch(path: &Path, binary: &pe::Binary, edits: &Edits) -> Result<()> {
    let mut bytes = fs::read(path).map_err(|e| io_error("read PE", path, e))?;
    for import in binary.imports() {
        let old = import.name();
        if let Some(e) = edits
            .imports
            .iter()
            .find(|e| e.kind == ImportKind::Normal && e.old_name == old)
        {
            name_patch(&mut bytes, binary, import.name_rva(), &old, &e.new_name)?;
        }
    }
    if let Some(dir) = binary.data_directory_by_type(Type::DELAY_IMPORT_DESCRIPTOR)
        && dir.size() > 0
    {
        let start = name_offset(binary, dir.rva())?;
        for (index, import) in binary.delay_imports().enumerate() {
            let old = import.name();
            if let Some(e) = edits
                .imports
                .iter()
                .find(|e| e.kind == ImportKind::Delay && e.old_name == old)
            {
                if index
                    .checked_mul(32)
                    .is_none_or(|offset| offset + 32 > dir.size() as usize)
                {
                    return Err(malformed());
                }
                let rva = read_u32(&bytes, start + index * 32 + 4)?;
                name_patch(&mut bytes, binary, rva, &old, &e.new_name)?;
            }
        }
    }
    if let Some(name) = &edits.self_identity {
        let export = binary.export().ok_or_else(malformed)?;
        name_patch(&mut bytes, binary, export.name_rva(), &export.name(), name)?;
    }
    if edits.remove_pe_signature {
        let dir = binary.cert_dir().ok_or_else(malformed)?;
        let start = dir.rva() as usize;
        let end = start
            .checked_add(dir.size() as usize)
            .ok_or_else(malformed)?;
        if start == 0 || end > bytes.len() {
            return Err(malformed());
        }
        // Certificate table is a file offset, not an RVA. Preserve any
        // unrelated overlay instead of moving its bytes.
        if end == bytes.len() {
            bytes.truncate(start);
        } else {
            bytes[start..end].fill(0);
        }
        let offset = optional(&bytes)? + 112 + 4 * 8;
        write_u32(&mut bytes, offset, 0)?;
        write_u32(&mut bytes, offset + 4, 0)?;
    }
    checksum(&mut bytes)?;
    fs::write(path, bytes).map_err(|e| io_error("write PE", path, e))
}

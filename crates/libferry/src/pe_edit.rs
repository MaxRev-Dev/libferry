//! PE name-only editor: fit in place, then append a section, then use raw padding.

use crate::{
    model::{Edits, Error, ImportKind, PeEditBackend, Result},
    plan::io_error,
};
use lief::pe::{self, data_directory::Type};
use std::{collections::BTreeMap, fs, path::Path};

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

// Each field is the 4-byte RVA of a name in an existing import, delay
// import or export descriptor. No import table or code is relocated.
struct NameEdit<'a> {
    field: usize,
    old: String,
    new: &'a str,
}

fn name_edits<'a>(
    bytes: &[u8],
    binary: &pe::Binary,
    edits: &'a Edits,
) -> Result<Vec<NameEdit<'a>>> {
    let mut result = Vec::new();
    for (index, import) in binary.imports().enumerate() {
        let old = import.name();
        if let Some(e) = edits
            .imports
            .iter()
            .find(|e| e.kind == ImportKind::Normal && e.old_name == old)
        {
            let dir = binary.import_dir().ok_or_else(malformed)?;
            let field = name_offset(binary, dir.rva())? + index * 20 + 12;
            if read_u32(bytes, field)? != import.name_rva() {
                return Err(malformed());
            }
            result.push(NameEdit {
                field,
                old,
                new: &e.new_name,
            });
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
                result.push(NameEdit {
                    field: start + index * 32 + 4,
                    old,
                    new: &e.new_name,
                });
            }
        }
    }
    if let Some(name) = &edits.self_identity {
        let export = binary.export().ok_or_else(malformed)?;
        let dir = binary.export_dir().ok_or_else(malformed)?;
        let field = name_offset(binary, dir.rva())? + 12;
        if read_u32(bytes, field)? != export.name_rva() {
            return Err(malformed());
        }
        result.push(NameEdit {
            field,
            old: export.name(),
            new: name,
        });
    }
    // Always confirm the descriptor points to the exact string LIEF saw,
    // including for longer replacements where the old bytes stay untouched.
    for edit in &result {
        let offset = name_offset(binary, read_u32(bytes, edit.field)?)?;
        if bytes.get(offset..offset + edit.old.len()) != Some(edit.old.as_bytes())
            || bytes.get(offset + edit.old.len()) != Some(&0)
        {
            return Err(malformed());
        }
    }
    Ok(result)
}

const SECTION_SIZE: usize = 40;
const READ_ONLY_DATA: u32 = 0x4000_0040;
const DISALLOWED: u32 = 0xa200_0000; // executable, writable, discardable

struct Section {
    header: usize,
    virtual_size: u32,
    rva: u32,
    raw_size: u32,
    raw: u32,
    flags: u32,
}

struct Layout {
    opt: usize,
    header_end: usize,
    header_limit: usize,
    raw_end: u32,
    image_end: u32,
    section_alignment: u32,
    file_alignment: u32,
    sections: Vec<Section>,
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(
        bytes
            .get(offset..offset + 2)
            .ok_or_else(malformed)?
            .try_into()
            .map_err(|_| malformed())?,
    ))
}

fn align(value: u32, alignment: u32) -> Result<u32> {
    if !alignment.is_power_of_two() {
        return Err(malformed());
    }
    value
        .checked_add(alignment - 1)
        .map(|v| v & !(alignment - 1))
        .ok_or_else(malformed)
}

impl Layout {
    fn read(bytes: &[u8]) -> Result<Self> {
        let opt = optional(bytes)?;
        let count = read_u16(bytes, opt - 18)? as usize;
        let table = opt + read_u16(bytes, opt - 4)? as usize;
        let header_end = table + count * SECTION_SIZE;
        let mut header_limit = read_u32(bytes, opt + 60)? as usize;
        let mut raw_end = header_limit as u32;
        let image_end = read_u32(bytes, opt + 56)?;
        let section_alignment = read_u32(bytes, opt + 32)?;
        let file_alignment = read_u32(bytes, opt + 36)?;
        if header_end > header_limit
            || header_limit > bytes.len()
            || count == 0
            || !section_alignment.is_power_of_two()
            || !file_alignment.is_power_of_two()
        {
            return Err(malformed());
        }
        let mut sections = Vec::new();
        for index in 0..count {
            let header = table + index * SECTION_SIZE;
            let section = Section {
                header,
                virtual_size: read_u32(bytes, header + 8)?,
                rva: read_u32(bytes, header + 12)?,
                raw_size: read_u32(bytes, header + 16)?,
                raw: read_u32(bytes, header + 20)?,
                flags: read_u32(bytes, header + 36)?,
            };
            if section.raw_size != 0 {
                let end = section
                    .raw
                    .checked_add(section.raw_size)
                    .ok_or_else(malformed)?;
                if section.raw < header_end as u32 || end as usize > bytes.len() {
                    return Err(malformed());
                }
                header_limit = header_limit.min(section.raw as usize);
                raw_end = raw_end.max(end);
            }
            if section
                .rva
                .checked_add(section.virtual_size.max(section.raw_size))
                .is_none_or(|end| end > image_end)
            {
                return Err(malformed());
            }
            sections.push(section);
        }
        Ok(Self {
            opt,
            header_end,
            header_limit,
            raw_end,
            image_end,
            section_alignment,
            file_alignment,
            sections,
        })
    }
}

/// Append one read-only initialized-data section containing distinct names.
/// Never move an existing section, overwrite occupied header bytes or
/// displace overlay data.
fn append_names(bytes: &mut Vec<u8>, layout: &Layout, pending: &[&NameEdit<'_>]) -> Result<bool> {
    let header = layout.header_end;
    if layout.sections.len() >= 96
        || header + SECTION_SIZE > layout.header_limit
        || bytes[header..header + SECTION_SIZE].iter().any(|b| *b != 0)
        || bytes.len() > layout.raw_end as usize
    {
        return Ok(false);
    }
    let mut payload = Vec::new();
    let mut names = BTreeMap::new();
    for edit in pending {
        names.entry(edit.new).or_insert_with(|| {
            let offset = payload.len();
            payload.extend_from_slice(edit.new.as_bytes());
            payload.push(0);
            offset
        });
    }
    let virtual_size = u32::try_from(payload.len()).map_err(|_| malformed())?;
    let raw_size = align(virtual_size, layout.file_alignment)?;
    let raw = align(layout.raw_end, layout.file_alignment)?;
    let rva = align(layout.image_end, layout.section_alignment)?;
    let end = raw.checked_add(raw_size).ok_or_else(malformed)?;
    let image_end = align(
        rva.checked_add(virtual_size.max(raw_size))
            .ok_or_else(malformed)?,
        layout.section_alignment,
    )?;
    let initialized = read_u32(bytes, layout.opt + 8)?
        .checked_add(raw_size)
        .ok_or_else(malformed)?;
    bytes.resize(end as usize, 0);
    bytes[raw as usize..raw as usize + payload.len()].copy_from_slice(&payload);
    bytes[header..header + 8].copy_from_slice(b".dllname");
    for (offset, value) in [
        (8, virtual_size),
        (12, rva),
        (16, raw_size),
        (20, raw),
        (36, READ_ONLY_DATA),
    ] {
        write_u32(bytes, header + offset, value)?;
    }
    let count = (layout.sections.len() + 1) as u16;
    bytes[layout.opt - 18..layout.opt - 16].copy_from_slice(&count.to_le_bytes());
    write_u32(bytes, layout.opt + 8, initialized)?;
    write_u32(bytes, layout.opt + 56, image_end)?;
    for edit in pending {
        write_u32(
            bytes,
            edit.field,
            rva.checked_add(names[edit.new] as u32)
                .ok_or_else(malformed)?,
        )?;
    }
    Ok(true)
}

/// First-fit placement in zero-filled, file-backed read-only section tails.
/// Compute every placement before making any change, so failure is a clean
/// signal to try the last-resort LIEF rebuild.
fn pad_names(bytes: &mut [u8], layout: &Layout, pending: &[&NameEdit<'_>]) -> Result<bool> {
    let mut used = vec![0u32; layout.sections.len()];
    let mut names = BTreeMap::new();
    for edit in pending {
        if names.contains_key(edit.new) {
            continue;
        }
        let length = u32::try_from(edit.new.len() + 1).map_err(|_| malformed())?;
        let mut placed = None;
        for (index, section) in layout.sections.iter().enumerate() {
            if section.flags & DISALLOWED != 0
                || section.flags & READ_ONLY_DATA != READ_ONLY_DATA
                || section.virtual_size == 0
                || section.virtual_size >= section.raw_size
            {
                continue;
            }
            let start = section
                .virtual_size
                .checked_add(used[index])
                .ok_or_else(malformed)?;
            let end = start.checked_add(length).ok_or_else(malformed)?;
            let next = layout
                .sections
                .iter()
                .filter(|s| s.rva > section.rva)
                .map(|s| s.rva)
                .min()
                .unwrap_or(layout.image_end);
            if end > section.raw_size || section.rva.checked_add(end).is_none_or(|end| end > next) {
                continue;
            }
            let offset = section.raw as usize + start as usize;
            if !bytes[offset..offset + length as usize]
                .iter()
                .all(|b| *b == 0)
            {
                continue;
            }
            used[index] += length;
            placed = Some((section.rva + start, offset));
            break;
        }
        let Some(location) = placed else {
            return Ok(false);
        };
        names.insert(edit.new, location);
    }
    for (name, (_, offset)) in &names {
        bytes[*offset..*offset + name.len()].copy_from_slice(name.as_bytes());
    }
    for (section, used) in layout.sections.iter().zip(used) {
        if used != 0 {
            write_u32(bytes, section.header + 8, section.virtual_size + used)?;
        }
    }
    for edit in pending {
        write_u32(bytes, edit.field, names[edit.new].0)?;
    }
    Ok(true)
}

fn validate_edits(path: &Path, binary: &pe::Binary, edits: &Edits) -> Result<()> {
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
    if edits.imports.is_empty() && edits.self_identity.is_none() && !edits.remove_pe_signature {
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

/// Prepare the name-only edit in memory, also used by planning to choose
/// the exact backend without writing the source. If neither direct long-name
/// placement works, the bytes contain only fitting edits/signature removal
/// for the LIEF rebuild to finish.
fn prepare(
    path: &Path,
    binary: &pe::Binary,
    edits: &Edits,
) -> Result<(Option<PeEditBackend>, Vec<u8>)> {
    validate_edits(path, binary, edits)?;
    if edits.imports.is_empty() && edits.self_identity.is_none() && !edits.remove_pe_signature {
        return Ok((None, Vec::new()));
    }
    let mut bytes = fs::read(path).map_err(|e| io_error("read PE", path, e))?;
    let all = name_edits(&bytes, binary, edits)?;
    let mut pending = Vec::new();
    for edit in &all {
        let rva = read_u32(&bytes, edit.field)?;
        if edit.new.len() <= edit.old.len() {
            name_patch(&mut bytes, binary, rva, &edit.old, edit.new)?;
        } else {
            pending.push(edit);
        }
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
    let selected = if pending.is_empty() {
        PeEditBackend::InPlace
    } else {
        let layout = Layout::read(&bytes)?;
        if append_names(&mut bytes, &layout, &pending)? {
            PeEditBackend::AppendedSection
        } else if pad_names(&mut bytes, &layout, &pending)? {
            PeEditBackend::SectionPadding
        } else {
            if edits
                .imports
                .iter()
                .any(|e| e.kind == ImportKind::Delay && e.new_name.len() > e.old_name.len())
            {
                return Err(Error::new(
                    "no PE name-section or padding space; longer delay imports are unsupported by the LIEF fallback",
                ));
            }
            PeEditBackend::LiefRebuild
        }
    };
    Ok((Some(selected), bytes))
}

pub(crate) fn backend(
    path: &Path,
    binary: &pe::Binary,
    edits: &Edits,
) -> Result<Option<PeEditBackend>> {
    prepare(path, binary, edits).map(|(selected, _)| selected)
}

pub(crate) fn capability(path: &Path, binary: &pe::Binary, edits: &Edits) -> Result<()> {
    if backend(path, binary, edits)? != edits.pe_backend {
        return Err(Error::new(
            "recorded PE edit backend does not match required edits",
        ));
    }
    Ok(())
}

pub(crate) fn patch(path: &Path, binary: &pe::Binary, edits: &Edits) -> Result<()> {
    let (selected, mut bytes) = prepare(path, binary, edits)?;
    if selected != edits.pe_backend {
        return Err(Error::new(
            "recorded PE edit backend does not match required edits",
        ));
    }
    if selected.is_none() {
        return Ok(());
    }
    checksum(&mut bytes)?;
    fs::write(path, bytes).map_err(|e| io_error("write PE", path, e))
}

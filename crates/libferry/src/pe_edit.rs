//! PE name-only editor: fit in place, then append a section, then use raw padding.

use crate::{
    model::{Edits, Error, ErrorKind, ImportKind, PeEditBackend, Result},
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

/// A forwarder is encoded as MODULE.symbol or MODULE.#ordinal, where
/// Windows resolves the module by appending .dll.
pub(crate) fn forward_library(module: &str) -> Result<String> {
    crate::plan::flat_name(module)?;
    if module.contains('.') || !module.is_ascii() {
        return Err(Error::new(format!(
            "unsupported PE forwarder module {module:?}"
        )));
    }
    Ok(format!("{module}.dll"))
}

fn forward_module(name: &str) -> Result<&str> {
    let stem = name
        .get(..name.len().saturating_sub(4))
        .filter(|_| name.to_ascii_lowercase().ends_with(".dll"))
        .ok_or_else(|| Error::new("PE forwarder destination must have a .dll extension"))?;
    forward_library(stem)?;
    Ok(stem)
}

// Return editable forwarder strings from their EAT entries. A forwarder
// must remain within the export data-directory RVA range after relocation.
fn forwarder_edits(bytes: &[u8], binary: &pe::Binary, edits: &Edits) -> Result<Vec<NameEdit>> {
    if !edits.imports.iter().any(|e| e.kind == ImportKind::Forward) {
        return Ok(Vec::new());
    }
    let Some(export) = binary.export() else {
        return Ok(Vec::new());
    };
    let dir = binary.export_dir().ok_or_else(malformed)?;
    let end = dir.rva().checked_add(dir.size()).ok_or_else(malformed)?;
    let eat = name_offset(binary, export.export_addr_table_rva())?;
    let mut result = Vec::new();
    for entry in export.entries() {
        let Some(fwd) = entry.forward_info() else {
            continue;
        };
        let library = forward_library(&fwd.library)?;
        let Some(edit) = edits
            .imports
            .iter()
            .find(|e| e.kind == ImportKind::Forward && e.old_name == library)
        else {
            continue;
        };
        let index = u32::from(entry.ordinal())
            .checked_sub(export.ordinal_base())
            .ok_or_else(malformed)?;
        if index >= export.export_addr_table_cnt() || fwd.function.is_empty() {
            return Err(malformed());
        }
        let field = eat + index as usize * 4;
        let rva = read_u32(bytes, field)?;
        let old = format!("{}.{}", fwd.library, fwd.function);
        if rva < dir.rva()
            || rva
                .checked_add(old.len() as u32 + 1)
                .is_none_or(|r| r > end)
        {
            return Err(malformed());
        }
        let offset = name_offset(binary, rva)?;
        if bytes.get(offset..offset + old.len()) != Some(old.as_bytes())
            || bytes.get(offset + old.len()) != Some(&0)
        {
            return Err(malformed());
        }
        result.push(NameEdit {
            field,
            old,
            new: format!("{}.{}", forward_module(&edit.new_name)?, fwd.function),
        });
    }
    Ok(result)
}

// Each field is the 4-byte RVA of a name in an existing import, delay
// import or export descriptor. No import table or code is relocated.
struct NameEdit {
    field: usize,
    old: String,
    new: String,
}

fn name_edits(bytes: &[u8], binary: &pe::Binary, edits: &Edits) -> Result<Vec<NameEdit>> {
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
                new: e.new_name.clone(),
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
                    new: e.new_name.clone(),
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
            new: name.clone(),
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

// Ordinary strings can share storage. A relocated export directory is one
// contiguous payload so every forwarded RVA remains within its range.
struct Payload {
    data: Vec<u8>,
    fields: Vec<usize>,
    alignment: u32,
}

fn name_payloads(pending: &[&NameEdit]) -> Vec<Payload> {
    let mut names = BTreeMap::<&str, usize>::new();
    let mut payloads = Vec::<Payload>::new();
    for edit in pending {
        let index = *names.entry(&edit.new).or_insert_with(|| {
            let mut data = edit.new.as_bytes().to_vec();
            data.push(0);
            payloads.push(Payload {
                data,
                fields: Vec::new(),
                alignment: 1,
            });
            payloads.len() - 1
        });
        payloads[index].fields.push(edit.field);
    }
    payloads
}

fn write_payloads(
    bytes: &mut [u8],
    payloads: &[Payload],
    locations: &[(u32, usize)],
) -> Result<()> {
    for (payload, &(rva, offset)) in payloads.iter().zip(locations) {
        bytes[offset..offset + payload.data.len()].copy_from_slice(&payload.data);
        for &field in &payload.fields {
            write_u32(bytes, field, rva)?;
        }
    }
    Ok(())
}

fn append_refusal(bytes: &[u8], layout: &Layout) -> Option<&'static str> {
    let header = layout.header_end;
    if layout.sections.len() >= 96
        || header + SECTION_SIZE > layout.header_limit
        || bytes[header..header + SECTION_SIZE].iter().any(|b| *b != 0)
    {
        Some("no header room for another section")
    } else if bytes.len() > layout.raw_end as usize {
        Some("overlay present")
    } else {
        None
    }
}

/// Append one read-only initialized-data section after checking its header
/// space and ensuring no overlay data would be displaced.
fn append_names(
    bytes: &mut Vec<u8>,
    layout: &Layout,
    payloads: &[Payload],
) -> Result<Vec<(u32, usize)>> {
    let header = layout.header_end;
    let mut size = 0u32;
    let mut offsets = Vec::new();
    for payload in payloads {
        size = align(size, payload.alignment)?;
        offsets.push(size);
        size = size
            .checked_add(u32::try_from(payload.data.len()).map_err(|_| malformed())?)
            .ok_or_else(malformed)?;
    }
    let virtual_size = size;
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
    let locations: Vec<_> = offsets
        .into_iter()
        .map(|offset| (rva + offset, (raw + offset) as usize))
        .collect();
    write_payloads(bytes, payloads, &locations)?;
    Ok(locations)
}

/// First-fit placement in zero-filled, file-backed read-only section tails.
/// Compute every placement before making any change. On failure the caller
/// can try the last-resort LIEF rebuild for ordinary names; longer forwarder
/// and delay-import names require direct placement.
fn pad_names(
    bytes: &mut [u8],
    layout: &Layout,
    payloads: &[Payload],
) -> Result<Option<Vec<(u32, usize)>>> {
    let mut used = vec![0u32; layout.sections.len()];
    let mut locations = Vec::new();
    for payload in payloads {
        let length = u32::try_from(payload.data.len()).map_err(|_| malformed())?;
        let mut placed = None;
        for (index, section) in layout.sections.iter().enumerate() {
            if section.flags & DISALLOWED != 0
                || section.flags & READ_ONLY_DATA != READ_ONLY_DATA
                || section.virtual_size == 0
                || section.virtual_size >= section.raw_size
            {
                continue;
            }
            let start = align(
                section
                    .virtual_size
                    .checked_add(used[index])
                    .ok_or_else(malformed)?,
                payload.alignment,
            )?;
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
            let previous_end =
                section.raw as usize + section.virtual_size as usize + used[index] as usize;
            if !bytes[previous_end..offset + length as usize]
                .iter()
                .all(|b| *b == 0)
            {
                continue;
            }
            used[index] = end - section.virtual_size;
            placed = Some((section.rva + start, offset));
            break;
        }
        let Some(location) = placed else {
            return Ok(None);
        };
        locations.push(location);
    }
    for (section, used) in layout.sections.iter().zip(used) {
        if used != 0 {
            write_u32(bytes, section.header + 8, section.virtual_size + used)?;
        }
    }
    write_payloads(bytes, payloads, &locations)?;
    Ok(Some(locations))
}

/// Move the complete export directory, rebasing the directory's RVA fields
/// and the name/EAT pointers that address data inside it. Actual exported
/// code/data RVAs stay unchanged. Tables outside the directory stay in place.
fn relocate_export(
    bytes: &mut [u8],
    binary: &pe::Binary,
    original_offset: usize,
    (rva, offset): (u32, usize),
    payload_size: usize,
    forward_offsets: &[(usize, u32)],
) -> Result<()> {
    let dir = binary.export_dir().ok_or_else(malformed)?;
    let export = binary.export().ok_or_else(malformed)?;
    let size = dir.size() as usize;
    if size < 40 {
        return Err(malformed());
    }
    let old_start = dir.rva();
    let old_end = old_start.checked_add(dir.size()).ok_or_else(malformed)?;
    // Ordinary long-name edits have already updated the original Name
    // field. Copy the header/table bytes after those writes.
    bytes.copy_within(original_offset..original_offset + size, offset);
    let rebase = |value: u32| {
        if (old_start..old_end).contains(&value) {
            rva.checked_add(value - old_start).ok_or_else(malformed)
        } else {
            Ok(value)
        }
    };
    for field in [12, 28, 32, 36] {
        let value = rebase(read_u32(bytes, offset + field)?)?;
        write_u32(bytes, offset + field, value)?;
    }
    let new_end = rva
        .checked_add(u32::try_from(payload_size).map_err(|_| malformed())?)
        .ok_or_else(malformed)?;
    for (table, count, is_eat) in [
        (
            export.export_addr_table_rva(),
            export.export_addr_table_cnt(),
            true,
        ),
        (
            export.names_addr_table_rva(),
            export.names_addr_table_cnt(),
            false,
        ),
    ] {
        if count == 0 {
            continue;
        }
        let start = name_offset(binary, table)?;
        for index in 0..count as usize {
            let old_field = start + 4 * index;
            let field = if (original_offset..original_offset + size).contains(&old_field) {
                if old_field + 4 > original_offset + size {
                    return Err(malformed());
                }
                offset + old_field - original_offset
            } else {
                old_field
            };
            let old_value = read_u32(bytes, field)?;
            let value = if let Some((_, relative)) =
                forward_offsets.iter().find(|(f, _)| *f == old_field)
            {
                rva.checked_add(*relative).ok_or_else(malformed)?
            } else {
                rebase(old_value)?
            };
            if is_eat
                && !(old_start..old_end).contains(&old_value)
                && (rva..new_end).contains(&value)
            {
                return Err(Error::new(
                    "relocated export directory overlaps a direct export RVA",
                ));
            }
            write_u32(bytes, field, value)?;
        }
    }
    let directory = optional(bytes)? + 112;
    write_u32(bytes, directory, rva)?;
    write_u32(
        bytes,
        directory + 4,
        u32::try_from(payload_size).map_err(|_| malformed())?,
    )?;
    Ok(())
}

/// ARM64EC and ARM64X images hold code for two architectures. Their load
/// configuration points to extra metadata (CHPE); in other 64-bit images the
/// field is zero or absent.
pub(crate) fn is_hybrid(binary: &pe::Binary) -> bool {
    binary
        .load_configuration()
        .and_then(|config| config.chpe_metadata_pointer())
        .is_some_and(|pointer| pointer != 0)
}

/// Whether the image names a load configuration that cannot be read, so that
/// [`is_hybrid`] cannot tell what the file is.
fn has_unreadable_load_configuration(binary: &pe::Binary) -> bool {
    binary
        .data_directory_by_type(Type::LOAD_CONFIG_TABLE)
        .is_some_and(|dir| dir.rva() != 0)
        && binary.load_configuration().is_none()
}

pub(crate) fn has_certificate(binary: &pe::Binary) -> bool {
    binary
        .cert_dir()
        .is_some_and(|d| d.size() != 0 || d.rva() != 0)
}

fn validate_edits(path: &Path, binary: &pe::Binary, edits: &Edits) -> Result<()> {
    if edits.select_slice.is_some()
        || edits.lookup_paths.is_some()
        || !edits.version_dependencies.is_empty()
    {
        return Err(Error::new("non-PE edit requested"));
    }
    let signed = has_certificate(binary);
    let identity = binary.export().map(|e| e.name());
    if edits.imports.is_empty() && edits.self_identity.is_none() && !edits.remove_pe_signature {
        return Ok(());
    }
    // The loader patches headers and tables of an ARM64X image for x64
    // processes. Those patches would not follow an edit.
    if is_hybrid(binary) {
        return Err(Error::new(
            "editing ARM64X PE images is unsupported; keep the names of this file and its dependencies",
        ));
    }
    if has_unreadable_load_configuration(binary) {
        return Err(Error::new(
            "editing PE images with an unreadable load configuration is unsupported",
        ));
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
        crate::plan::flat_name(&e.new_name).map_err(|e| e.with_kind(ErrorKind::UnsupportedEdit))?;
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
                ImportKind::Forward => binary.export().is_some_and(|export| {
                    export.entries().any(|entry| {
                        entry.forward_info().is_some_and(|f| {
                            forward_library(&f.library).is_ok_and(|name| name == e.old_name)
                        })
                    })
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
        crate::plan::flat_name(name).map_err(|e| e.with_kind(ErrorKind::UnsupportedEdit))?;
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
) -> Result<(Option<PeEditBackend>, Option<String>, Vec<u8>)> {
    validate_edits(path, binary, edits)?;
    if edits.imports.is_empty() && edits.self_identity.is_none() && !edits.remove_pe_signature {
        return Ok((None, None, Vec::new()));
    }
    let mut bytes = fs::read(path).map_err(|e| io_error("read PE", path, e))?;
    let all = name_edits(&bytes, binary, edits)?;
    let forwards = forwarder_edits(&bytes, binary, edits)?;
    let mut long_forwards = Vec::new();
    for edit in &forwards {
        if edit.new.len() <= edit.old.len() {
            let rva = read_u32(&bytes, edit.field)?;
            name_patch(&mut bytes, binary, rva, &edit.old, &edit.new)?;
        } else {
            long_forwards.push(edit);
        }
    }
    let mut pending = Vec::new();
    for edit in &all {
        let rva = read_u32(&bytes, edit.field)?;
        if edit.new.len() <= edit.old.len() {
            name_patch(&mut bytes, binary, rva, &edit.old, &edit.new)?;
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
    let mut reason = None;
    let selected = if pending.is_empty() && long_forwards.is_empty() {
        PeEditBackend::InPlace
    } else {
        let layout = Layout::read(&bytes)?;
        let mut payloads = name_payloads(&pending);
        let mut forward_offsets = Vec::new();
        let mut original_offset = None;
        if !long_forwards.is_empty() {
            let dir = binary.export_dir().ok_or_else(malformed)?;
            let start = name_offset(binary, dir.rva())?;
            let end = dir
                .rva()
                .checked_add(dir.size().checked_sub(1).ok_or_else(malformed)?)
                .ok_or_else(malformed)?;
            if name_offset(binary, end)? != start + dir.size() as usize - 1 {
                return Err(malformed());
            }
            original_offset = Some(start);
            let mut data = bytes
                .get(start..start + dir.size() as usize)
                .ok_or_else(malformed)?
                .to_vec();
            for edit in long_forwards {
                forward_offsets.push((
                    edit.field,
                    u32::try_from(data.len()).map_err(|_| malformed())?,
                ));
                data.extend_from_slice(edit.new.as_bytes());
                data.push(0);
            }
            // Place this larger contiguous request first.
            payloads.insert(
                0,
                Payload {
                    data,
                    fields: Vec::new(),
                    alignment: 4,
                },
            );
        }
        let refusal = append_refusal(&bytes, &layout);
        reason = Some(match refusal {
            Some(why) => {
                format!("longer names do not fit in place; appended section refused: {why}")
            }
            None => "longer names do not fit in place".into(),
        });
        let (selected, locations) = if refusal.is_none() {
            (
                PeEditBackend::AppendedSection,
                append_names(&mut bytes, &layout, &payloads)?,
            )
        } else if let Some(locations) = pad_names(&mut bytes, &layout, &payloads)? {
            (PeEditBackend::SectionPadding, locations)
        } else {
            reason
                .as_mut()
                .unwrap()
                .push_str("; no padding fits; LIEF rebuild required");
            if original_offset.is_some() {
                return Err(Error::new(
                    "no PE name-section or padding space for longer forwarded exports",
                ));
            }
            if edits
                .imports
                .iter()
                .any(|e| e.kind == ImportKind::Delay && e.new_name.len() > e.old_name.len())
            {
                return Err(Error::new(
                    "no PE name-section or padding space; longer delay imports are unsupported by the LIEF fallback",
                ));
            }
            (PeEditBackend::LiefRebuild, Vec::new())
        };
        if let Some(start) = original_offset {
            relocate_export(
                &mut bytes,
                binary,
                start,
                locations[0],
                payloads[0].data.len(),
                &forward_offsets,
            )?;
        }
        selected
    };
    Ok((Some(selected), reason, bytes))
}

pub(crate) fn backend(
    path: &Path,
    binary: &pe::Binary,
    edits: &Edits,
) -> Result<(Option<PeEditBackend>, Option<String>)> {
    prepare(path, binary, edits).map(|(selected, reason, _)| (selected, reason))
}

pub(crate) fn capability(path: &Path, binary: &pe::Binary, edits: &Edits) -> Result<()> {
    if backend(path, binary, edits)?.0 != edits.pe_backend {
        return Err(Error::new(
            "recorded PE edit backend does not match required edits",
        ));
    }
    Ok(())
}

pub(crate) fn patch(path: &Path, binary: &pe::Binary, edits: &Edits) -> Result<()> {
    let (selected, _, mut bytes) = prepare(path, binary, edits)?;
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

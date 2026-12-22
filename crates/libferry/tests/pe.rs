use libferry::backend::LiefBackend;
use libferry::config::{ConfigPatch, Preset, RenameMode, Seed};
use libferry::model::PeEditBackend;
use libferry::{Config, EditingBackend, Target, apply, check, plan};
use std::{fs, path::Path};

fn setup(root: &Path) -> Config {
    let input = root.join("input");
    fs::create_dir(&input).unwrap();
    for entry in
        fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/binaries/win-x64"))
            .unwrap()
    {
        let entry = entry.unwrap();
        fs::copy(entry.path(), input.join(entry.file_name())).unwrap();
    }
    Config::merge(
        &Preset::flat().unwrap(),
        None,
        ConfigPatch {
            target: Some(Target::WinX64),
            output: Some(root.join("bundle")),
            search_roots: Some(vec![input.clone()]),
            seeds: Some(vec![Seed {
                path: input.join("a.dll"),
                role: None,
                destination: None,
            }]),
            ..Default::default()
        },
        root,
    )
    .unwrap()
}

#[test]
fn fitting_names_preserve_file_size_and_import_symbols() {
    edit_and_verify(PeEditBackend::InPlace);
}

#[test]
fn long_names_append_one_read_only_section_and_preserve_other_bytes() {
    edit_and_verify(PeEditBackend::AppendedSection);
}

#[test]
fn long_names_use_read_only_padding_when_header_is_occupied() {
    edit_and_verify(PeEditBackend::SectionPadding);
}

#[test]
fn lief_rebuild_is_last_resort_when_both_placements_are_blocked() {
    edit_and_verify(PeEditBackend::LiefRebuild);
}

fn edit_and_verify(backend: PeEditBackend) {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let mut config = setup(&root);
    if backend == PeEditBackend::InPlace {
        config.seeds.push(Seed {
            path: root.join("input/b-dependency.dll"),
            role: None,
            destination: Some("b.dll".into()),
        });
    } else {
        config.rename.mode = RenameMode::Suffix;
        config.rename.suffix = Some("-test".into());
        if backend == PeEditBackend::SectionPadding || backend == PeEditBackend::LiefRebuild {
            block_section_header(
                &root.join("input/a.dll"),
                backend == PeEditBackend::LiefRebuild,
            );
        }
    }
    let bundle = plan(&config).unwrap();
    assert_eq!(bundle.files.len(), 3);
    let entry = bundle
        .files
        .iter()
        .find(|f| f.destination == "a.dll")
        .unwrap();
    assert_eq!(entry.edits.pe_backend, Some(backend));
    let edits = serde_json::to_value(&entry.edits).unwrap();
    let reason = edits["pe_fallback_reason"].as_str();
    match backend {
        PeEditBackend::InPlace => assert_eq!(reason, None),
        PeEditBackend::AppendedSection => assert!(reason.unwrap().contains("longer names")),
        PeEditBackend::SectionPadding => assert!(reason.unwrap().contains("no header room")),
        PeEditBackend::LiefRebuild => {
            assert!(reason.unwrap().contains("no header room"));
            assert!(reason.unwrap().contains("no padding"));
            assert!(reason.unwrap().contains("LIEF rebuild"));
        }
    }
    apply(&bundle).unwrap();
    assert!(check(&config).unwrap().success());
    let a = config.output.join("a.dll");
    let binary = lief::pe::Binary::parse(&a).unwrap();
    assert_eq!(
        binary.optional_header().checksum(),
        binary.compute_checksum()
    );
    let before = LiefBackend.inspect(&entry.source, Target::WinX64).unwrap();
    let after = LiefBackend.inspect(&a, Target::WinX64).unwrap();
    assert_eq!(
        before
            .imports
            .iter()
            .map(|i| &i.symbols)
            .collect::<Vec<_>>(),
        after.imports.iter().map(|i| &i.symbols).collect::<Vec<_>>()
    );
    if backend == PeEditBackend::InPlace || backend == PeEditBackend::SectionPadding {
        assert_eq!(
            fs::metadata(&a).unwrap().len(),
            fs::metadata(&entry.source).unwrap().len()
        );
    }
    if backend == PeEditBackend::AppendedSection || backend == PeEditBackend::SectionPadding {
        assert_only_long_name_edits(&entry.source, &a, &entry.edits, backend);
        let b = bundle
            .files
            .iter()
            .find(|f| f.destination == "b-dependency-test.dll")
            .unwrap();
        let b_output = config.output.join(&b.destination);
        assert_eq!(
            LiefBackend
                .inspect(&b_output, Target::WinX64)
                .unwrap()
                .self_identity
                .as_deref(),
            Some("b-dependency-test.dll")
        );
        assert_only_long_name_edits(
            &b.source,
            &b_output,
            &b.edits,
            PeEditBackend::AppendedSection,
        );
    }
    // Execute only these committed, trusted test fixtures on matching hosts.
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        let result = std::process::Command::new("python").arg("-c").arg("import ctypes,sys; a=ctypes.WinDLL(sys.argv[1],winmode=0x1100); assert a.fixture_a()==42").arg(&a).current_dir(&root).status().unwrap();
        assert!(result.success());
    }
}

#[test]
fn windows_matching_is_case_insensitive_and_requires_vc_runtime() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let config = setup(&root);
    let old = root.join("input/b-dependency.dll");
    let intermediate = root.join("input/temporary.dll");
    fs::rename(&old, &intermediate).unwrap();
    fs::rename(&intermediate, root.join("input/B-DEPENDENCY.DLL")).unwrap();
    let bundle = plan(&config).unwrap();
    assert_eq!(bundle.files.len(), 3);
    apply(&bundle).unwrap();
    assert!(check(&config).unwrap().success());
    assert!(
        config
            .policy
            .rules
            .iter()
            .any(|r| r.hard && r.id.contains("api-ms-win"))
    );
}

// For static tests only, move an existing fixture's descriptor to a
// delay-import directory. This test input is never executed.
fn with_delay_import(path: &Path) {
    use lief::generic::Section;
    let binary = lief::pe::Binary::parse(path).unwrap();
    let section = binary.section_by_name(".rdata").unwrap();
    let base = section.virtual_address() as usize;
    let raw = section.pointerto_raw_data() as usize;
    let end = section.virtual_size() as usize;
    let table = raw + end;
    assert!(end + 64 <= section.sizeof_raw_data() as usize);
    let mut bytes = fs::read(path).unwrap();
    let opt = binary.dos_header().addressof_new_exeheader() as usize + 24;
    let normal = binary.import_dir().unwrap();
    let import_at = raw + normal.rva() as usize - base;
    let get = |offset: usize| u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
    let lookup = get(import_at);
    let name = get(import_at + 12);
    let iat = get(import_at + 16);
    // First descriptor imports fixture_b from b-dependency.dll.
    assert_eq!(binary.imports().next().unwrap().name(), "b-dependency.dll");
    let size = normal.size() as usize;
    bytes.copy_within(import_at + 20..import_at + size, import_at);
    bytes[import_at + size - 20..import_at + size].fill(0);
    for (index, value) in [1u32, name, 0, iat, lookup, 0, 0, 0]
        .into_iter()
        .enumerate()
    {
        bytes[table + index * 4..table + index * 4 + 4].copy_from_slice(&value.to_le_bytes());
    }
    bytes[table + 32..table + 64].fill(0);
    // Extend the section's virtual size to include the synthetic directory.
    let section_table = opt + 240;
    let section_index = binary
        .sections()
        .position(|s| s.name() == ".rdata")
        .unwrap();
    let virtual_size = section_table + section_index * 40 + 8;
    bytes[virtual_size..virtual_size + 4].copy_from_slice(&((end + 64) as u32).to_le_bytes());
    let delay = opt + 112 + 13 * 8;
    bytes[delay..delay + 4].copy_from_slice(&((base + end) as u32).to_le_bytes());
    bytes[delay + 4..delay + 8].copy_from_slice(&64u32.to_le_bytes());
    fs::write(path, bytes).unwrap();
}

#[test]
fn delay_imports_are_required_and_fitting_edits_preserve_symbols() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let mut config = setup(&root);
    let a = root.join("input/a.dll");
    with_delay_import(&a);
    let before = LiefBackend.inspect(&a, Target::WinX64).unwrap();
    let delayed = before
        .imports
        .iter()
        .find(|i| i.kind == libferry::model::ImportKind::Delay)
        .unwrap();
    assert_eq!(delayed.name, "b-dependency.dll");
    assert_eq!(delayed.symbols, ["fixture_b"]);
    config.rename.mode = RenameMode::Suffix;
    config.rename.suffix = Some("-test".into());
    let long = plan(&config).unwrap();
    apply(&long).unwrap();
    let output = LiefBackend
        .inspect(&config.output.join("a.dll"), Target::WinX64)
        .unwrap();
    let renamed = output
        .imports
        .iter()
        .find(|i| i.kind == libferry::model::ImportKind::Delay)
        .unwrap();
    assert_eq!(renamed.name, "b-dependency-test.dll");
    assert_eq!(renamed.symbols, delayed.symbols);
    let entry = long
        .files
        .iter()
        .find(|f| f.destination == "a.dll")
        .unwrap();
    assert_only_long_name_edits(
        &a,
        &config.output.join("a.dll"),
        &entry.edits,
        PeEditBackend::AppendedSection,
    );
    config.output = root.join("short-bundle");
    config.rename.mode = RenameMode::None;
    config.rename.suffix = None;
    config.seeds.push(Seed {
        path: root.join("input/b-dependency.dll"),
        role: None,
        destination: Some("b.dll".into()),
    });
    let bundle = plan(&config).unwrap();
    apply(&bundle).unwrap();
    let output = LiefBackend
        .inspect(&config.output.join("a.dll"), Target::WinX64)
        .unwrap();
    let after = output
        .imports
        .iter()
        .find(|i| i.kind == libferry::model::ImportKind::Delay)
        .unwrap();
    assert_eq!(after.name, "b.dll");
    assert_eq!(after.symbols, delayed.symbols);
    fs::remove_file(config.output.join("b.dll")).unwrap();
    assert!(!check(&config).unwrap().success());
}

#[test]
fn vc_runtime_is_resolved_from_explicit_redist_and_kept() {
    use libferry::model::{Edits, ImportKind, ImportRename};
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let mut config = setup(&root);
    let redist = root.join("redist");
    fs::create_dir(&redist).unwrap();
    let a = root.join("input/a.dll");
    // Use the trusted fixture to exercise a VC-shaped dependency name.
    // It is a fixture, not the actual Microsoft redistributable.
    let b = root.join("input/b-dependency.dll");
    let vc = redist.join("vcruntime140.dll");
    fs::copy(b, &vc).unwrap();
    LiefBackend
        .edit(
            &vc,
            Target::WinX64,
            &Edits {
                self_identity: Some("vcruntime140.dll".into()),
                pe_backend: Some(PeEditBackend::InPlace),
                ..Default::default()
            },
        )
        .unwrap();
    LiefBackend
        .edit(
            &a,
            Target::WinX64,
            &Edits {
                imports: vec![ImportRename {
                    old_name: "b-dependency.dll".into(),
                    new_name: "vcruntime140.dll".into(),
                    kind: ImportKind::Normal,
                }],
                pe_backend: Some(PeEditBackend::InPlace),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(
        plan(&config)
            .unwrap_err()
            .to_string()
            .contains("vcruntime140.dll")
    );
    config.redist_roots.push(redist);
    config.rename.mode = RenameMode::Suffix;
    config.rename.suffix = Some("-test".into());
    let bundle = plan(&config).unwrap();
    assert!(
        bundle
            .files
            .iter()
            .any(|f| f.destination == "vcruntime140.dll")
    );
    apply(&bundle).unwrap();
    assert!(check(&config).unwrap().success());
}

fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap())
}
fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}
fn header_offsets(bytes: &[u8]) -> (usize, usize, usize, usize) {
    let pe = u32_at(bytes, 0x3c) as usize;
    let opt = pe + 24;
    (
        pe,
        opt,
        opt + u16_at(bytes, pe + 20) as usize,
        u16_at(bytes, pe + 6) as usize,
    )
}

// Occupy unused header bytes so a section header cannot be added safely.
// Optionally occupy all read-only section padding to force the LIEF fallback.
fn block_section_header(path: &Path, block_padding: bool) {
    let mut bytes = fs::read(path).unwrap();
    let (_, opt, table, count) = header_offsets(&bytes);
    let header_end = table + count * 40;
    let first_raw = (0..count)
        .map(|i| u32_at(&bytes, table + i * 40 + 20) as usize)
        .filter(|&n| n > 0)
        .min()
        .unwrap();
    let limit = (u32_at(&bytes, opt + 60) as usize).min(first_raw);
    assert!(limit >= header_end + 40);
    bytes[header_end..limit].fill(0xff);
    if block_padding {
        for i in 0..count {
            let at = table + i * 40;
            let flags = u32_at(&bytes, at + 36);
            let vs = u32_at(&bytes, at + 8) as usize;
            let rs = u32_at(&bytes, at + 16) as usize;
            let raw = u32_at(&bytes, at + 20) as usize;
            if flags & 0xe2000040 == 0x40000040 && vs > 0 && rs > vs {
                bytes[raw + vs..raw + rs].fill(0xff);
            }
        }
    }
    fs::write(path, bytes).unwrap();
}

fn rva_offset(bytes: &[u8], rva: u32) -> usize {
    let (_, _, table, count) = header_offsets(bytes);
    for i in 0..count {
        let at = table + i * 40;
        let base = u32_at(bytes, at + 12);
        let raw = u32_at(bytes, at + 20);
        if let Some(delta) = rva.checked_sub(base)
            && delta < u32_at(bytes, at + 16)
        {
            return (raw + delta) as usize;
        }
    }
    panic!("RVA not mapped: {rva:#x}");
}

// Independently assert that *all* original bytes are preserved other than
// the permitted header fields, name pointer fields and new zero-padding data.
fn assert_only_long_name_edits(
    source: &Path,
    output: &Path,
    edits: &libferry::model::Edits,
    path: PeEditBackend,
) {
    use libferry::model::ImportKind;
    let before = fs::read(source).unwrap();
    let after = fs::read(output).unwrap();
    let (pe, opt, table, count) = header_offsets(&before);
    let (_, _, after_table, after_count) = header_offsets(&after);
    assert_eq!(table, after_table);
    let mut allowed = vec![false; before.len()];
    let mut permit = |offset: usize, len: usize| allowed[offset..offset + len].fill(true);
    permit(opt + 64, 4); // checksum
    // SizeOfImage changes only when a new section is added.
    let binary = lief::pe::Binary::parse(source).unwrap();
    for edit in &edits.imports {
        assert!(edit.new_name.len() > edit.old_name.len());
        let field = match edit.kind {
            ImportKind::Normal => {
                let index = binary
                    .imports()
                    .position(|i| i.name() == edit.old_name)
                    .unwrap();
                rva_offset(&before, binary.import_dir().unwrap().rva()) + 20 * index + 12
            }
            ImportKind::Delay => {
                let index = binary
                    .delay_imports()
                    .position(|i| i.name() == edit.old_name)
                    .unwrap();
                let dir = binary
                    .data_directory_by_type(lief::pe::data_directory::Type::DELAY_IMPORT_DESCRIPTOR)
                    .unwrap();
                rva_offset(&before, dir.rva()) + 32 * index + 4
            }
            _ => panic!("unexpected import kind"),
        };
        let new = rva_offset(&after, u32_at(&after, field));
        assert_eq!(
            &after[new..new + edit.new_name.len()],
            edit.new_name.as_bytes()
        );
        assert_eq!(after[new + edit.new_name.len()], 0);
        permit(field, 4);
    }
    if let Some(identity) = &edits.self_identity {
        let dir = binary.export_dir().unwrap();
        let field = rva_offset(&before, dir.rva()) + 12;
        let new = rva_offset(&after, u32_at(&after, field));
        assert_eq!(&after[new..new + identity.len()], identity.as_bytes());
        assert_eq!(after[new + identity.len()], 0);
        permit(field, 4);
    }
    match path {
        PeEditBackend::AppendedSection => {
            assert_eq!(after_count, count + 1);
            let new_header = table + 40 * count;
            assert_eq!(&after[new_header..new_header + 8], b".dllname");
            assert_eq!(u32_at(&after, new_header + 36), 0x40000040);
            assert_eq!(u32_at(&after, new_header + 20) as usize, before.len());
            assert_eq!(
                after.len() - before.len(),
                u32_at(&after, new_header + 16) as usize
            );
            let virtual_size = u32_at(&after, new_header + 8) as usize;
            let payload = &after[before.len()..before.len() + virtual_size];
            assert_eq!(payload.last(), Some(&0));
            let actual: std::collections::BTreeSet<_> =
                payload[..payload.len() - 1].split(|&b| b == 0).collect();
            let expected: std::collections::BTreeSet<_> = edits
                .imports
                .iter()
                .map(|e| e.new_name.as_bytes())
                .chain(edits.self_identity.iter().map(|s| s.as_bytes()))
                .collect();
            assert_eq!(actual, expected);
            assert!(after[before.len() + virtual_size..].iter().all(|&b| b == 0));
            permit(opt + 56, 4); // SizeOfImage
            permit(pe + 6, 2); // NumberOfSections
            permit(opt + 8, 4); // SizeOfInitializedData
            permit(new_header, 40);
        }
        PeEditBackend::SectionPadding => {
            assert_eq!(after_count, count);
            assert_eq!(before.len(), after.len());
            let mut grew = false;
            for i in 0..count {
                let at = table + i * 40;
                let old = u32_at(&before, at + 8) as usize;
                let new = u32_at(&after, at + 8) as usize;
                if new != old {
                    let raw = u32_at(&before, at + 20) as usize;
                    assert!(new > old);
                    assert!(new <= u32_at(&before, at + 16) as usize);
                    assert!(before[raw + old..raw + new].iter().all(|&b| b == 0));
                    permit(at + 8, 4);
                    permit(raw + old, new - old);
                    grew = true;
                }
            }
            assert!(grew);
        }
        _ => panic!("not a direct relocation path"),
    }
    for i in 0..before.len() {
        assert!(
            allowed[i] || before[i] == after[i],
            "unrelated PE byte was changed at {i:#x}"
        );
    }
}

#[test]
fn long_delay_name_uses_padding_and_refuses_when_no_direct_space_remains() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let mut config = setup(&root);
    let source = root.join("input/a.dll");
    with_delay_import(&source);
    block_section_header(&source, false);
    config.rename.mode = RenameMode::Suffix;
    config.rename.suffix = Some("-test".into());
    let bundle = plan(&config).unwrap();
    let entry = bundle
        .files
        .iter()
        .find(|f| f.destination == "a.dll")
        .unwrap();
    assert_eq!(entry.edits.pe_backend, Some(PeEditBackend::SectionPadding));
    apply(&bundle).unwrap();
    assert!(check(&config).unwrap().success());
    assert_only_long_name_edits(
        &source,
        &config.output.join("a.dll"),
        &entry.edits,
        PeEditBackend::SectionPadding,
    );
    config.output = root.join("no-space");
    block_section_header(&source, true);
    let error = plan(&config).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("longer delay imports are unsupported")
    );
    assert!(!config.output.exists());
}

#[test]
fn overlay_stays_at_original_offset_and_blocks_new_section() {
    use std::io::Write;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let mut config = setup(&root);
    let source = root.join("input/a.dll");
    fs::OpenOptions::new()
        .append(true)
        .open(&source)
        .unwrap()
        .write_all(b"fixture overlay bytes")
        .unwrap();
    config.rename.mode = RenameMode::Suffix;
    config.rename.suffix = Some("-test".into());
    let mut bundle = plan(&config).unwrap();
    let entry = bundle
        .files
        .iter()
        .find(|f| f.destination == "a.dll")
        .unwrap();
    assert_eq!(entry.edits.pe_backend, Some(PeEditBackend::SectionPadding));
    assert!(
        entry
            .edits
            .pe_fallback_reason
            .as_deref()
            .unwrap()
            .contains("overlay present")
    );
    // Apply must honor the planned method, not switch to the last-resort
    // rebuild just because a caller changes the saved plan.
    bundle
        .files
        .iter_mut()
        .find(|f| f.destination == "a.dll")
        .unwrap()
        .edits
        .pe_backend = Some(PeEditBackend::LiefRebuild);
    assert!(
        apply(&bundle)
            .unwrap_err()
            .to_string()
            .contains("recorded PE edit backend")
    );
    assert!(!config.output.exists());
    let bundle = plan(&config).unwrap();
    let entry = bundle
        .files
        .iter()
        .find(|f| f.destination == "a.dll")
        .unwrap();
    apply(&bundle).unwrap();
    let output = config.output.join("a.dll");
    assert_only_long_name_edits(
        &source,
        &output,
        &entry.edits,
        PeEditBackend::SectionPadding,
    );
    assert!(
        fs::read(output)
            .unwrap()
            .ends_with(b"fixture overlay bytes")
    );
}

fn forwarder_setup(root: &Path) -> Config {
    let config = setup(root);
    fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/binaries/win-forwarder/b-dependency.dll"),
        root.join("input/b-dependency.dll"),
    )
    .unwrap();
    config
}

// Read forwarded entries independently from the export address table. The
// Windows loader treats an RVA as a forwarder only inside the export range.
fn forwarder_strings(path: &Path) -> Vec<String> {
    let bytes = fs::read(path).unwrap();
    let (_, opt, _, _) = header_offsets(&bytes);
    let rva = u32_at(&bytes, opt + 112);
    let size = u32_at(&bytes, opt + 116);
    let export = rva_offset(&bytes, rva);
    let eat = rva_offset(&bytes, u32_at(&bytes, export + 28));
    let mut strings = Vec::new();
    for i in 0..u32_at(&bytes, export + 20) as usize {
        let function = u32_at(&bytes, eat + 4 * i);
        if (rva..rva + size).contains(&function) {
            let at = rva_offset(&bytes, function);
            let str = bytes[at..].split(|b| *b == 0).next().unwrap();
            strings.push(String::from_utf8(str.to_vec()).unwrap());
        }
    }
    strings.sort();
    strings
}

#[test]
fn forwarder_only_dependencies_are_required_by_plan_and_check() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let config = forwarder_setup(&root);
    let bundle = plan(&config).unwrap();
    assert_eq!(bundle.files.len(), 3);
    apply(&bundle).unwrap();
    assert!(check(&config).unwrap().success());
    fs::remove_file(config.output.join("c-dependency.dll")).unwrap();
    let report = check(&config).unwrap();
    assert!(!report.success());
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.dependency.as_deref() == Some("c-dependency.dll"))
    );
}

#[test]
fn forwarders_follow_renamed_dlls_in_place_and_in_new_storage() {
    for (suffix, padding) in [(None, false), (Some("-test"), false), (Some("-test"), true)] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let mut config = forwarder_setup(&root);
        let source = root.join("input/b-dependency.dll");
        let original = forwarder_strings(&source);
        assert!(original.contains(&"c-dependency.fixture_c".to_owned()));
        assert!(original.contains(&"c-dependency.#1".to_owned()));
        if padding {
            block_section_header(&source, false);
        }
        let (target, forwarder) = if let Some(suffix) = suffix {
            config.rename.mode = RenameMode::Suffix;
            config.rename.suffix = Some(suffix.into());
            ("c-dependency-test", "b-dependency-test.dll")
        } else {
            config.seeds.push(Seed {
                path: root.join("input/c-dependency.dll"),
                role: None,
                destination: Some("c.dll".into()),
            });
            ("c", "b-dependency.dll")
        };
        let bundle = plan(&config).unwrap();
        let entry = bundle
            .files
            .iter()
            .find(|f| f.destination == forwarder)
            .unwrap();
        assert_eq!(
            entry.edits.pe_backend,
            Some(match (suffix, padding) {
                (None, _) => PeEditBackend::InPlace,
                (Some(_), false) => PeEditBackend::AppendedSection,
                (Some(_), true) => PeEditBackend::SectionPadding,
            })
        );
        apply(&bundle).unwrap();
        let actual = forwarder_strings(&config.output.join(forwarder));
        let expected: Vec<_> = original
            .iter()
            .map(|s| s.replace("c-dependency.", &format!("{target}.")))
            .collect();
        let mut expected = expected;
        expected.sort();
        assert_eq!(actual, expected);
        assert!(check(&config).unwrap().success());
        #[cfg(all(windows, target_arch = "x86_64"))]
        {
            // A imports B's fixture_b, forwarded to C's fixture_c (40).
            // A adds one. Named and ordinal forwarding must load the moved DLL.
            let result = std::process::Command::new("python")
                .arg("-c")
                .arg("import ctypes,sys; a=ctypes.WinDLL(sys.argv[1],winmode=0x1100); b=ctypes.WinDLL(sys.argv[2],winmode=0x1100); assert a.fixture_a()==41; assert b.fixture_by_ordinal()==40")
                .arg(config.output.join("a.dll"))
                .arg(config.output.join(forwarder))
                .current_dir(&root).status().unwrap();
            assert!(result.success());
        }
        // Restore the old forwarder strings without restoring the target name.
        let old_output = config.output.join(forwarder);
        fs::copy(&source, &old_output).unwrap();
        if suffix.is_some() {
            use libferry::model::Edits;
            LiefBackend
                .edit(
                    &old_output,
                    Target::WinX64,
                    &Edits {
                        self_identity: Some(forwarder.to_owned()),
                        pe_backend: Some(if padding {
                            PeEditBackend::SectionPadding
                        } else {
                            PeEditBackend::AppendedSection
                        }),
                        ..Default::default()
                    },
                )
                .unwrap();
        }
        let report = check(&config).unwrap();
        assert!(!report.success());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.dependency.as_deref() == Some("c-dependency.dll"))
        );
    }
}

#[test]
fn existing_pe_export_name_mismatch_does_not_require_an_edit() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let mut config = setup(&root);
    let source = root.join("input/vendor.dll");
    fs::rename(root.join("input/c-dependency.dll"), &source).unwrap();
    let original = fs::read(&source).unwrap();
    config.seeds[0].path = source;
    for mode in [RenameMode::None, RenameMode::Suffix] {
        config.rename.mode = mode;
        config.rename.suffix = (mode == RenameMode::Suffix).then(|| "-test".into());
        config.output = root.join(format!("bundle-{mode:?}"));
        let bundle = plan(&config).unwrap();
        assert_eq!(bundle.files.len(), 1);
        assert_eq!(bundle.files[0].edits, Default::default());
        apply(&bundle).unwrap();
        assert_eq!(
            fs::read(config.output.join("vendor.dll")).unwrap(),
            original
        );
        assert!(check(&config).unwrap().success());
    }
}

#[test]
fn windows_api_set_policy_does_not_exclude_ordinary_api_named_dlls() {
    use libferry::model::{Edits, ImportKind, ImportRename};
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let config = setup(&root);
    let b = root.join("input/b-dependency.dll");
    fs::rename(
        root.join("input/c-dependency.dll"),
        root.join("input/api-client.dll"),
    )
    .unwrap();
    LiefBackend
        .edit(
            &b,
            Target::WinX64,
            &Edits {
                imports: vec![ImportRename {
                    old_name: "c-dependency.dll".into(),
                    new_name: "api-client.dll".into(),
                    kind: ImportKind::Normal,
                }],
                pe_backend: Some(PeEditBackend::InPlace),
                ..Default::default()
            },
        )
        .unwrap();
    let bundle = plan(&config).unwrap();
    assert!(
        bundle
            .files
            .iter()
            .any(|f| f.destination == "api-client.dll")
    );
    apply(&bundle).unwrap();
    assert!(check(&config).unwrap().success());
}

/// Makes `b-dependency.dll` import `name` instead of `c-dependency.dll`.
fn with_dependency(root: &Path, name: &str) {
    use libferry::model::{Edits, ImportKind, ImportRename};
    let old = "c-dependency.dll";
    LiefBackend
        .edit(
            &root.join("input/b-dependency.dll"),
            Target::WinX64,
            &Edits {
                imports: vec![ImportRename {
                    old_name: old.into(),
                    new_name: name.into(),
                    kind: ImportKind::Normal,
                }],
                pe_backend: Some(if name.len() <= old.len() {
                    PeEditBackend::InPlace
                } else {
                    PeEditBackend::AppendedSection
                }),
                ..Default::default()
            },
        )
        .unwrap();
}

#[test]
fn windows_components_with_runtime_like_names_are_left_to_windows() {
    for name in [
        "mfc42.dll",
        "mfc42u.dll",
        "mfcaptureengine.dll",
        "mfcore.dll",
        "mfcsubs.dll",
        "msvcp110_win.dll",
        "msvcp60.dll",
    ] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let mut config = setup(&root);
        with_dependency(&root, name);
        config.rename.mode = RenameMode::Suffix;
        config.rename.suffix = Some("-test".into());
        let redist = root.join("redist");
        fs::create_dir(&redist).unwrap();
        fs::copy(root.join("input/c-dependency.dll"), redist.join(name)).unwrap();
        config.redist_roots.push(redist);
        let bundle = plan(&config).unwrap();
        assert_eq!(bundle.files.len(), 2, "{name}");
        assert_eq!(bundle.warnings, [], "{name}");
        apply(&bundle).unwrap();
        assert!(check(&config).unwrap().success(), "{name}");

        config.output = root.join("local-copy");
        let copy = root.join("input").join(name);
        fs::copy(root.join("input/c-dependency.dll"), &copy).unwrap();
        let bundle = plan(&config).unwrap();
        assert_eq!(bundle.files.len(), 2, "{name}");
        assert_eq!(bundle.warnings.len(), 1, "{name}");
        let warning = &bundle.warnings[0].message;
        assert!(
            warning.contains(&format!("local copy {}", copy.display())),
            "{warning}"
        );
        assert!(warning.contains(&format!("windows:{name}")), "{warning}");
    }
}

#[test]
fn redistributable_runtimes_come_from_the_redist_roots_unrenamed() {
    for name in ["msvcp140.dll", "mfc140u.dll"] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let mut config = setup(&root);
        with_dependency(&root, name);
        config.rename.mode = RenameMode::Suffix;
        config.rename.suffix = Some("-test".into());
        let error = plan(&config).unwrap_err();
        assert_eq!(error.0.dependency.as_deref(), Some(name));
        // The redist root wins over a copy next to the importer.
        let redist = root.join("redist");
        fs::create_dir(&redist).unwrap();
        for directory in [&redist, &root.join("input")] {
            fs::copy(root.join("input/c-dependency.dll"), directory.join(name)).unwrap();
        }
        config.redist_roots.push(redist.clone());
        let bundle = plan(&config).unwrap();
        assert_eq!(bundle.files.len(), 3, "{name}");
        let runtime = bundle.files.iter().find(|f| f.destination == name).unwrap();
        assert_eq!(runtime.source, redist.join(name));
        apply(&bundle).unwrap();
        assert!(check(&config).unwrap().success(), "{name}");
    }
}

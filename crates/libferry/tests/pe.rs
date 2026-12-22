use libferry::backend::LiefBackend;
use libferry::config::{ConfigPatch, Preset, RenameMode, Seed};
use libferry::model::{Architecture, PeEditBackend};
use libferry::{Config, EditingBackend, Target, apply, check, plan};
use std::{
    fs,
    path::{Path, PathBuf},
};

const TARGETS: [Target; 2] = [Target::WinX64, Target::WinArm64];

fn fixtures(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/binaries")
        .join(name)
}

/// Whether this process can load DLLs for `target`. A CI job must not skip the
/// load because its tests were built for another architecture.
fn loads_natively(target: Target) -> bool {
    let arch = match target.architecture() {
        Architecture::X64 => "x86_64",
        Architecture::Arm64 => "aarch64",
    };
    let native = cfg!(windows) && std::env::consts::ARCH == arch;
    let required = std::env::var("LIBFERRY_REQUIRE_REAL").as_deref() == Ok("1")
        && std::env::var("LIBFERRY_TEST_RID").is_ok_and(|rid| rid == target.to_string());
    assert!(
        native || !required,
        "the {target} job cannot load {target} DLLs"
    );
    native
}

/// Loads the DLLs as `a` and `b` in a new process and runs `check`.
fn load(root: &Path, dlls: &[&Path], check: &str) {
    let script = format!(
        "import ctypes,sys; a,b=[ctypes.WinDLL(p,winmode=0x1100) for p in (sys.argv[1],sys.argv[-1])]; {check}"
    );
    let result = std::process::Command::new("python")
        .arg("-c")
        .arg(script)
        .args(dlls)
        .current_dir(root)
        .status()
        .unwrap();
    assert!(result.success());
}

fn setup(root: &Path, target: Target) -> Config {
    let input = root.join("input");
    fs::create_dir(&input).unwrap();
    for entry in fs::read_dir(fixtures(&target.to_string())).unwrap() {
        let entry = entry.unwrap();
        fs::copy(entry.path(), input.join(entry.file_name())).unwrap();
    }
    Config::merge(
        &Preset::flat().unwrap(),
        None,
        ConfigPatch {
            target: Some(target),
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
    for target in TARGETS {
        edit_and_verify_target(backend, target);
    }
}

fn edit_and_verify_target(backend: PeEditBackend, target: Target) {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let mut config = setup(&root, target);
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
    let before = LiefBackend.inspect(&entry.source, target).unwrap();
    let after = LiefBackend.inspect(&a, target).unwrap();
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
                .inspect(&b_output, target)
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
    if loads_natively(target) {
        load(&root, &[&a], "assert a.fixture_a()==42");
    }
}

#[test]
fn windows_matching_is_case_insensitive_and_requires_vc_runtime() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let config = setup(&root, Target::WinX64);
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
    for target in TARGETS {
        delay_imports_are_required_and_fitting_edits_preserve_symbols_for(target);
    }
}

fn delay_imports_are_required_and_fitting_edits_preserve_symbols_for(target: Target) {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let mut config = setup(&root, target);
    let a = root.join("input/a.dll");
    with_delay_import(&a);
    let before = LiefBackend.inspect(&a, target).unwrap();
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
        .inspect(&config.output.join("a.dll"), target)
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
        .inspect(&config.output.join("a.dll"), target)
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
    for target in TARGETS {
        vc_runtime_is_resolved_from_explicit_redist_and_kept_for(target);
    }
}

fn vc_runtime_is_resolved_from_explicit_redist_and_kept_for(target: Target) {
    use libferry::model::{Edits, ImportKind, ImportRename};
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let mut config = setup(&root, target);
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
            target,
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
            target,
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
    for target in TARGETS {
        long_delay_name_uses_padding_and_refuses_when_no_direct_space_remains_for(target);
    }
}

fn long_delay_name_uses_padding_and_refuses_when_no_direct_space_remains_for(target: Target) {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let mut config = setup(&root, target);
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
    let mut config = setup(&root, Target::WinX64);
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

fn forwarder_setup(root: &Path, target: Target) -> Config {
    let config = setup(root, target);
    let fixture = match target {
        Target::WinArm64 => "win-arm64-forwarder",
        _ => "win-forwarder",
    };
    fs::copy(
        fixtures(fixture).join("b-dependency.dll"),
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
    for target in TARGETS {
        forwarder_only_dependencies_are_required_by_plan_and_check_for(target);
    }
}

fn forwarder_only_dependencies_are_required_by_plan_and_check_for(target: Target) {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let config = forwarder_setup(&root, target);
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
    for target in TARGETS {
        forwarders_follow_renamed_dlls_in_place_and_in_new_storage_for(target);
    }
}

fn forwarders_follow_renamed_dlls_in_place_and_in_new_storage_for(target: Target) {
    for (suffix, padding) in [(None, false), (Some("-test"), false), (Some("-test"), true)] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let mut config = forwarder_setup(&root, target);
        let source = root.join("input/b-dependency.dll");
        let original = forwarder_strings(&source);
        assert!(original.contains(&"c-dependency.fixture_c".to_owned()));
        assert!(original.contains(&"c-dependency.#1".to_owned()));
        if padding {
            block_section_header(&source, false);
        }
        let (module, forwarder) = if let Some(suffix) = suffix {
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
            .map(|s| s.replace("c-dependency.", &format!("{module}.")))
            .collect();
        let mut expected = expected;
        expected.sort();
        assert_eq!(actual, expected);
        assert!(check(&config).unwrap().success());
        if loads_natively(target) {
            // A imports B's fixture_b, forwarded to C's fixture_c (40).
            // A adds one. Named and ordinal forwarding must load the moved DLL.
            load(
                &root,
                &[&config.output.join("a.dll"), &config.output.join(forwarder)],
                "assert a.fixture_a()==41; assert b.fixture_by_ordinal()==40",
            );
        }
        // Restore the old forwarder strings without restoring the target name.
        let old_output = config.output.join(forwarder);
        fs::copy(&source, &old_output).unwrap();
        if suffix.is_some() {
            use libferry::model::Edits;
            LiefBackend
                .edit(
                    &old_output,
                    target,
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
    let mut config = setup(&root, Target::WinX64);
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
    let config = setup(&root, Target::WinX64);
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

// Give a fixture a load configuration, optionally with the pointer that marks
// hybrid (ARM64EC or ARM64X) images. For static tests only.
fn with_load_config(path: &Path, hybrid: bool) {
    let mut bytes = fs::read(path).unwrap();
    let (_, opt, table, count) = header_offsets(&bytes);
    let header = (0..count)
        .map(|i| table + i * 40)
        .find(|&at| bytes[at..at + 8] == *b".buildid")
        .unwrap();
    let rva = u32_at(&bytes, header + 12);
    let raw = u32_at(&bytes, header + 20) as usize;
    let (at, size) = (0x40, 0x140); // the size that current MSVC linkers write
    assert!(u32_at(&bytes, header + 8) <= at);
    assert!(at + size <= u32_at(&bytes, header + 16));
    let mut put = |offset: usize, value: u32| {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    };
    put(header + 8, at + size);
    put(opt + 112 + 10 * 8, rva + at);
    put(opt + 112 + 10 * 8 + 4, size);
    let config = raw + at as usize;
    put(config, size);
    if hybrid {
        let base = lief::pe::Binary::parse(path)
            .unwrap()
            .optional_header()
            .imagebase();
        let metadata = base + u64::from(rva);
        put(config + 0xc8, metadata as u32);
        put(config + 0xcc, (metadata >> 32) as u32);
    }
    fs::write(path, bytes).unwrap();
}

#[test]
fn files_for_the_other_windows_architecture_are_rejected() {
    for (target, other) in [
        (Target::WinX64, Target::WinArm64),
        (Target::WinArm64, Target::WinX64),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let mut config = setup(&root, target);
        apply(&plan(&config).unwrap()).unwrap();
        // The importer matches the target, but a dependency does not.
        let dependency = fixtures(&other.to_string()).join("c-dependency.dll");
        for directory in ["input", "bundle"] {
            fs::copy(&dependency, root.join(directory).join("c-dependency.dll")).unwrap();
        }
        let refusal = "incompatible PE architecture";
        let report = check(&config).unwrap();
        assert!(!report.success());
        assert!(
            report.findings.iter().any(|f| f.message.contains(refusal)),
            "{target}: {report:?}"
        );
        config.output = root.join("other");
        let error = plan(&config).unwrap_err().to_string();
        assert!(error.contains(refusal), "{target}: {error}");
    }
}

#[test]
fn arm64x_files_are_copied_unchanged_but_never_edited() {
    let target = Target::WinArm64;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let mut config = setup(&root, target);
    let source = root.join("input/b-dependency.dll");
    with_load_config(&source, true);
    let bundle = plan(&config).unwrap();
    assert_eq!(bundle.files.len(), 3);
    apply(&bundle).unwrap();
    assert_eq!(
        fs::read(&source).unwrap(),
        fs::read(config.output.join("b-dependency.dll")).unwrap()
    );
    assert!(check(&config).unwrap().success());

    // Renaming the file edits its own name; renaming its dependency edits an import.
    config.output = root.join("renamed");
    config.rename.mode = RenameMode::Suffix;
    config.rename.suffix = Some("-test".into());
    for keep in ["c-dependency.dll", "b-dependency.dll"] {
        config.rename.keep = vec![keep.into()];
        let error = plan(&config).unwrap_err();
        assert!(error.to_string().contains("ARM64X"), "{error}");
        assert_eq!(error.0.binary.as_deref(), Some(source.as_path()));
        assert!(!config.output.exists());
    }
    config.rename.keep = vec!["b-*".into(), "c-*".into()];
    apply(&plan(&config).unwrap()).unwrap();
}

#[test]
fn arm64ec_files_are_refused_by_both_windows_targets() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let config = setup(&root, Target::WinX64);
    let source = root.join("input/b-dependency.dll");
    with_load_config(&source, true);
    let error = plan(&config).unwrap_err().to_string();
    assert!(error.contains("ARM64EC"), "{error}");
    let error = LiefBackend
        .inspect(&source, Target::WinArm64)
        .unwrap_err()
        .to_string();
    assert!(error.contains("ARM64EC"), "{error}");
}

#[test]
fn a_load_configuration_without_hybrid_metadata_can_be_edited() {
    for target in TARGETS {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let mut config = setup(&root, target);
        with_load_config(&root.join("input/b-dependency.dll"), false);
        config.rename.mode = RenameMode::Suffix;
        config.rename.suffix = Some("-test".into());
        apply(&plan(&config).unwrap()).unwrap();
        assert!(check(&config).unwrap().success());
    }
}

/// Makes `b-dependency.dll` import `name` instead of `c-dependency.dll`.
fn with_dependency(root: &Path, target: Target, name: &str) {
    use libferry::model::{Edits, ImportKind, ImportRename};
    let old = "c-dependency.dll";
    LiefBackend
        .edit(
            &root.join("input/b-dependency.dll"),
            target,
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

fn on_both_targets<'a>(names: &'a [&'a str]) -> impl Iterator<Item = (Target, &'a str)> {
    TARGETS
        .into_iter()
        .flat_map(move |target| names.iter().map(move |&name| (target, name)))
}

// The copies of the system DLL have another case than the import, and one is in
// the folder that Visual C++ runtime names are looked up in first.
#[test]
fn system_dlls_are_left_out_with_a_warning_about_local_copies() {
    let name = "d3d11.dll";
    for target in TARGETS {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let mut config = setup(&root, target);
        with_dependency(&root, target, name);
        let copy = name.to_ascii_uppercase();
        let redist = root.join("redist");
        fs::create_dir(&redist).unwrap();
        for directory in [&root.join("input"), &redist] {
            fs::copy(
                fixtures(&target.to_string()).join("c-dependency.dll"),
                directory.join(&copy),
            )
            .unwrap();
        }
        config.redist_roots.push(redist);
        config.rename.mode = RenameMode::Suffix;
        config.rename.suffix = Some("-test".into());
        let bundle = plan(&config).unwrap();
        assert_eq!(bundle.files.len(), 2, "{target}");
        assert!(
            bundle.warnings.iter().any(|w| {
                w.message.contains(&copy) && w.message.contains(&format!("windows:{name}"))
            }),
            "{target}: {:?}",
            bundle.warnings
        );
        apply(&bundle).unwrap();
        assert!(check(&config).unwrap().success());
    }
}

#[test]
fn files_with_an_unreadable_load_configuration_are_copied_but_not_edited() {
    // Directory address relative to `.buildid`, directory size, section size.
    for (address, size, section_size) in [
        (0x40, 0, 0x180),            // no size
        (0x0fff_0000, 0x140, 0x180), // outside every section
        (0x40, 0x140, 0x100),        // runs past the end of its section
    ] {
        for target in TARGETS {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().canonicalize().unwrap();
            let mut config = setup(&root, target);
            let source = root.join("input/b-dependency.dll");
            with_load_config(&source, false);
            let mut bytes = fs::read(&source).unwrap();
            let (_, opt, table, count) = header_offsets(&bytes);
            let header = (0..count)
                .map(|i| table + i * 40)
                .find(|&at| bytes[at..at + 8] == *b".buildid")
                .unwrap();
            let rva = u32_at(&bytes, header + 12) + address;
            for (offset, value) in [
                (header + 8, section_size),
                (opt + 112 + 10 * 8, rva),
                (opt + 112 + 10 * 8 + 4, size),
            ] {
                bytes[offset..offset + 4].copy_from_slice(&u32::to_le_bytes(value));
            }
            fs::write(&source, &bytes).unwrap();
            apply(&plan(&config).unwrap()).unwrap();
            assert_eq!(
                fs::read(config.output.join("b-dependency.dll")).unwrap(),
                bytes
            );
            assert!(check(&config).unwrap().success());
            config.output = root.join("renamed");
            config.rename.mode = RenameMode::Suffix;
            config.rename.suffix = Some("-test".into());
            let error = plan(&config).unwrap_err();
            assert!(
                error.to_string().contains("load configuration"),
                "{target}: {error}"
            );
            assert_eq!(error.0.binary.as_deref(), Some(source.as_path()));
        }
    }
}

#[test]
fn windows_components_with_runtime_like_names_are_left_to_windows() {
    for (target, name) in on_both_targets(&[
        "mfc42.dll",
        "mfc42u.dll",
        "mfcaptureengine.dll",
        "mfcore.dll",
        "mfcsubs.dll",
        "msvcp110_win.dll",
        "msvcp60.dll",
    ]) {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let mut config = setup(&root, target);
        with_dependency(&root, target, name);
        config.rename.mode = RenameMode::Suffix;
        config.rename.suffix = Some("-test".into());
        let redist = root.join("redist");
        fs::create_dir(&redist).unwrap();
        fs::copy(root.join("input/c-dependency.dll"), redist.join(name)).unwrap();
        config.redist_roots.push(redist);
        let bundle = plan(&config).unwrap();
        assert_eq!(bundle.files.len(), 2, "{target} {name}");
        assert_eq!(bundle.warnings, [], "{target} {name}");
        apply(&bundle).unwrap();
        assert!(check(&config).unwrap().success(), "{target} {name}");

        config.output = root.join("local-copy");
        let copy = root.join("input").join(name);
        fs::copy(root.join("input/c-dependency.dll"), &copy).unwrap();
        let bundle = plan(&config).unwrap();
        assert_eq!(bundle.files.len(), 2, "{target} {name}");
        assert_eq!(bundle.warnings.len(), 1, "{target} {name}");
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
    for (target, name) in on_both_targets(&["msvcp140.dll", "mfc140u.dll"]) {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let mut config = setup(&root, target);
        with_dependency(&root, target, name);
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
        assert_eq!(bundle.files.len(), 3, "{target} {name}");
        let runtime = bundle.files.iter().find(|f| f.destination == name).unwrap();
        assert_eq!(runtime.source, redist.join(name));
        apply(&bundle).unwrap();
        assert!(check(&config).unwrap().success(), "{target} {name}");
    }
}

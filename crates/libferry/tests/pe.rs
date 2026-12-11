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
fn fitting_and_long_import_renames_preserve_symbols_and_checksum() {
    for backend in [PeEditBackend::InPlace, PeEditBackend::LiefRebuild] {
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
        }
        let bundle = plan(&config).unwrap();
        assert_eq!(bundle.files.len(), 3);
        let entry = bundle
            .files
            .iter()
            .find(|f| f.destination == "a.dll")
            .unwrap();
        assert_eq!(entry.edits.pe_backend, Some(backend));
        apply(&bundle).unwrap();
        assert!(check(&config).unwrap().success);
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
        if backend == PeEditBackend::InPlace {
            assert_eq!(
                fs::metadata(&a).unwrap().len(),
                fs::metadata(&entry.source).unwrap().len()
            );
        }
        // Execute only these committed, trusted test fixtures on matching hosts.
        #[cfg(all(windows, target_arch = "x86_64"))]
        {
            let result = std::process::Command::new("python").arg("-c").arg("import ctypes,sys; a=ctypes.WinDLL(sys.argv[1],winmode=0x1100); assert a.fixture_a()==42").arg(&a).current_dir(&root).status().unwrap();
            assert!(result.success());
        }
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
    assert!(check(&config).unwrap().success);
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
    assert!(
        plan(&config)
            .unwrap_err()
            .to_string()
            .contains("delay import")
    );
    config.rename.mode = RenameMode::None;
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
    assert!(!check(&config).unwrap().success);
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
    assert!(check(&config).unwrap().success);
}

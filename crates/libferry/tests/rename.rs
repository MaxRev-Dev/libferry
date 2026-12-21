use std::{fs, path::PathBuf, process::Command};

use libferry::backend::LiefBackend;
use libferry::config::{ConfigPatch, PathMapping, Preset, RenameMode, Seed};
use libferry::model::{DependencyResolution, ImportKind};
use libferry::{Config, EditingBackend, Plan, Target, apply, check, plan};
use lief::elf::{self, dynamic::Tag};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

struct Workspace {
    _temp: TempDir,
    root: PathBuf,
    input: PathBuf,
    config: Config,
}

impl Workspace {
    fn new(target: Target, mode: RenameMode) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let input = root.join("input");
        fs::create_dir(&input).unwrap();
        let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/binaries")
            .join(target.to_string());
        for entry in fs::read_dir(fixture).unwrap() {
            let entry = entry.unwrap();
            fs::copy(entry.path(), input.join(entry.file_name())).unwrap();
        }
        let mut config = Config::merge(
            &Preset::flat().unwrap(),
            None,
            ConfigPatch {
                target: Some(target),
                output: Some(root.join("bundle")),
                seeds: Some(vec![Seed {
                    path: input.join("liba.so"),
                    role: None,
                    destination: None,
                }]),
                search_roots: Some(vec![input.clone()]),
                ..Default::default()
            },
            &root,
        )
        .unwrap();
        config.rename.mode = mode;
        if mode == RenameMode::Suffix {
            config.rename.suffix = Some("-vendor".into());
        }
        Self {
            _temp: temp,
            root,
            input,
            config,
        }
    }

    fn digest(&self, name: &str) -> String {
        format!(
            "{:x}",
            Sha256::digest(fs::read(self.input.join(name)).unwrap())
        )
    }

    fn standalone(&self, output: PathBuf) -> Config {
        let mut config = self.config.clone();
        config.output = output;
        config.seeds.clear();
        config.search_roots.clear();
        config.rename = Default::default();
        config
    }

    fn verify(&self, b: &str, c: &str) -> Plan {
        let a = "liba.so";
        let original = [a, "libb.so.1", "libc-fixture.so.1"];
        let destinations = [a, b, c];
        let p = plan(&self.config).unwrap();
        assert_eq!(p.files.len(), 3);
        let json = p.to_json().unwrap();
        assert_eq!(json, plan(&self.config).unwrap().to_json().unwrap());
        assert!(!p.output_root.exists());
        for (i, old) in original.iter().enumerate() {
            let file = p
                .files
                .iter()
                .find(|f| f.source == self.input.join(old))
                .unwrap();
            assert_eq!(file.sha256, self.digest(old));
            assert_eq!(file.destination, destinations[i]);
            assert_eq!(
                file.edits.self_identity.as_deref(),
                (old != &destinations[i]).then_some(destinations[i])
            );
            if i < 2 {
                let old_dep = original[i + 1];
                let new_dep = destinations[i + 1];
                let import = file.imports.iter().find(|imp| imp.name == old_dep).unwrap();
                assert_eq!(
                    import.resolution,
                    DependencyResolution::Bundled {
                        destination: new_dep.into()
                    }
                );
                assert_eq!(file.edits.imports.len(), usize::from(old_dep != new_dep));
                assert_eq!(
                    file.edits.version_dependencies.len(),
                    usize::from(old_dep != new_dep)
                );
                if old_dep != new_dep {
                    let rename = &file.edits.imports[0];
                    assert_eq!(
                        (&*rename.old_name, &*rename.new_name, rename.kind),
                        (old_dep, new_dep, ImportKind::Normal)
                    );
                    let version = &file.edits.version_dependencies[0];
                    assert_eq!((&*version.old_name, &*version.new_name), (old_dep, new_dep));
                }
            }
        }
        apply(&Plan::from_json(&json).unwrap()).unwrap();
        let moved = self.root.join("moved");
        fs::rename(&p.output_root, &moved).unwrap();
        assert!(check(&self.standalone(moved.clone())).unwrap().success());
        assert_eq!(fs::read_dir(&moved).unwrap().count(), 3);
        for (i, old) in original.iter().enumerate() {
            let path = moved.join(destinations[i]);
            let before = LiefBackend
                .inspect(&self.input.join(old), p.target)
                .unwrap();
            let after = LiefBackend.inspect(&path, p.target).unwrap();
            assert_eq!(after.self_identity.as_deref(), Some(destinations[i]));
            assert_eq!(before.imported_symbols, after.imported_symbols);
            let mut expected_imports = before.imports;
            if i < 2 {
                let dep = expected_imports
                    .iter_mut()
                    .find(|imp| imp.name == original[i + 1])
                    .unwrap();
                assert_eq!(dep.version_requirements, ["FIXTURE_1.0"]);
                dep.name = destinations[i + 1].into();
                // Independently inspect the actual ELF verneed file name,
                // not just the backend's import metadata.
                let bin = elf::Binary::parse(&path).unwrap();
                let records: Vec<_> = bin
                    .symbols_version_requirement()
                    .map(|r| r.name())
                    .collect();
                assert!(records.contains(&destinations[i + 1].to_owned()));
                if destinations[i + 1] != original[i + 1] {
                    assert!(!records.contains(&original[i + 1].to_owned()));
                }
            }
            assert_eq!(after.imports, expected_imports);
            assert_eq!(after.runpath, Some(vec!["$ORIGIN".into()]));
            let file = p
                .files
                .iter()
                .find(|f| f.destination == destinations[i])
                .unwrap();
            assert_eq!(self.digest(old), file.sha256, "source bytes changed");
        }
        p
    }
}

#[test]
fn suffix_preserves_abi_versions_and_rewrites_every_reference() {
    Workspace::new(Target::LinuxArm64, RenameMode::Suffix)
        .verify("libb-vendor.so.1", "libc-fixture-vendor.so.1");
}

#[test]
fn hash_uses_first_sixteen_lowercase_hex_digits_of_original_bytes() {
    let ws = Workspace::new(Target::LinuxArm64, RenameMode::Hash);
    let b = format!("libb-{}.so.1", &ws.digest("libb.so.1")[..16]);
    let c = format!(
        "libc-fixture-{}.so.1",
        &ws.digest("libc-fixture.so.1")[..16]
    );
    ws.verify(&b, &c);
}

#[test]
fn keep_patterns_exempt_internal_libraries_from_rename() {
    let mut ws = Workspace::new(Target::LinuxArm64, RenameMode::Suffix);
    ws.config.rename.keep = vec!["lib?-fixture.so.*".into()];
    ws.verify("libb-vendor.so.1", "libc-fixture.so.1");
}

#[test]
fn no_rename_preserves_names_and_version_dependencies() {
    Workspace::new(Target::LinuxArm64, RenameMode::None).verify("libb.so.1", "libc-fixture.so.1");
}

#[test]
fn rename_collision_with_kept_seed_is_rejected_before_writing() {
    for mode in [RenameMode::Suffix, RenameMode::Hash] {
        let mut ws = Workspace::new(Target::LinuxArm64, mode);
        let collision = if mode == RenameMode::Suffix {
            "libb-vendor.so.1".into()
        } else {
            format!("libb-{}.so.1", &ws.digest("libb.so.1")[..16])
        };
        fs::copy(
            ws.input.join("libc-fixture.so.1"),
            ws.input.join(&collision),
        )
        .unwrap();
        ws.config.seeds.push(Seed {
            path: ws.input.join(&collision),
            role: None,
            destination: None,
        });
        let err = plan(&ws.config).unwrap_err();
        assert!(err.to_string().contains("conflicting destination"), "{err}");
        assert!(err.to_string().contains(&collision), "{err}");
        assert!(!ws.config.output.exists());
    }
}

#[test]
fn apply_refuses_rename_without_matching_version_edit() {
    let ws = Workspace::new(Target::LinuxArm64, RenameMode::Suffix);
    let mut p = plan(&ws.config).unwrap();
    p.files
        .iter_mut()
        .find(|f| f.destination == "liba.so")
        .unwrap()
        .edits
        .version_dependencies
        .clear();
    let err = apply(&p).unwrap_err();
    assert!(
        err.to_string().contains("missing version-dependency edit"),
        "{err}"
    );
    assert!(!p.output_root.exists());
}

#[test]
fn rename_converges_alias_references_to_one_versioned_library() {
    let mut ws = Workspace::new(Target::LinuxArm64, RenameMode::Suffix);
    let a_path = ws.input.join("liba.so");
    let mut a = elf::Binary::parse(&a_path).unwrap();
    // The canonical dependency also has a verneed record. The additional
    // absolute lookup names the same library via a declared target mapping.
    a.add_library("/target/libb.so.1");
    a.write(&a_path);
    ws.config.path_mappings.push(PathMapping {
        target_prefix: "/target".into(),
        host_root: ws.input.clone(),
    });
    let p = plan(&ws.config).unwrap();
    assert_eq!(p.files.len(), 3);
    let a_plan = p.files.iter().find(|f| f.destination == "liba.so").unwrap();
    assert_eq!(a_plan.edits.imports.len(), 2);
    assert_eq!(a_plan.edits.version_dependencies.len(), 1);
    apply(&p).unwrap();
    let a_path = p.output_root.join("liba.so");
    let after = LiefBackend.inspect(&a_path, p.target).unwrap();
    assert_eq!(
        after
            .imports
            .iter()
            .filter(|imp| imp.name == "libb-vendor.so.1")
            .count(),
        2
    );
    let bin = elf::Binary::parse(&a_path).unwrap();
    assert_eq!(
        bin.symbols_version_requirement()
            .filter(|r| r.name() == "libb-vendor.so.1")
            .count(),
        1
    );
    assert!(check(&ws.standalone(p.output_root)).unwrap().success());
}

#[test]
fn standalone_check_rejects_missing_soname_and_stale_version_dependency() {
    let ws = Workspace::new(Target::LinuxArm64, RenameMode::None);
    apply(&plan(&ws.config).unwrap()).unwrap();
    let config = ws.standalone(ws.config.output.clone());
    let b = config.output.join("libb.so.1");
    let saved = fs::read(&b).unwrap();
    let mut bin = elf::Binary::parse(&b).unwrap();
    bin.remove_dynamic_entries_by_tag(Tag::SONAME);
    bin.write(&b);
    let report = check(&config).unwrap();
    assert!(!report.success(), "library must retain its identity");
    fs::write(b, saved).unwrap();
    let a = config.output.join("liba.so");
    let mut bin = elf::Binary::parse(&a).unwrap();
    for mut r in bin.symbols_version_requirement() {
        if r.name() == "libb.so.1" {
            r.set_name("libb-stale.so.1");
        }
    }
    bin.write(&a);
    let report = check(&config).unwrap();
    assert!(!report.success());
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.message.contains("version dependency"))
    );
}

#[test]
fn trusted_renamed_fixture_loads_after_relocation_on_matching_linux() {
    let target = if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        Target::LinuxArm64
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        Target::LinuxX64
    } else {
        eprintln!(
            "SKIP native ELF rename load: requires matching Linux target (use Docker on macOS)"
        );
        return;
    };
    for mode in [RenameMode::None, RenameMode::Suffix, RenameMode::Hash] {
        let mut ws = Workspace::new(target, mode);
        ws.config.seeds.push(Seed {
            path: ws.input.join("fixture"),
            role: None,
            destination: None,
        });
        apply(&plan(&ws.config).unwrap()).unwrap();
        let moved = ws.root.join("moved");
        fs::rename(&ws.config.output, &moved).unwrap();
        fs::remove_dir_all(&ws.input).unwrap();
        assert!(check(&ws.standalone(moved.clone())).unwrap().success());
        let output = Command::new(moved.join("fixture"))
            .current_dir(&ws.root)
            .env_remove("LD_LIBRARY_PATH")
            .env_remove("LD_PRELOAD")
            .env_remove("LD_AUDIT")
            .output()
            .unwrap();
        assert!(output.status.success(), "{mode:?}: {output:?}");
        assert!(String::from_utf8_lossy(&output.stdout).contains("libferry fixture"));
    }
}

#[test]
fn renamed_elf_version_definition_base_matches_new_soname() {
    let ws = Workspace::new(Target::LinuxArm64, RenameMode::Suffix);
    apply(&plan(&ws.config).unwrap()).unwrap();
    let bin = elf::Binary::parse(ws.config.output.join("libc-fixture-vendor.so.1")).unwrap();
    let base = bin
        .symbols_version_definition()
        .find(|r| r.flags() & 1 != 0)
        .unwrap();
    assert_eq!(base.hash(), 0x0a392031);
    assert_eq!(
        base.auxiliary_symbols().next().unwrap().name(),
        "libc-fixture-vendor.so.1"
    );
}

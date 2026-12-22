use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use crate::backend::{EditingBackend, LiefBackend};
use crate::config::{ConfigPatch, PathMapping, Preset, Seed};
use crate::model::{DependencyResolution, Edits};
use crate::{Config, ErrorKind, Target, apply, check, plan};
use lief::elf::{
    self,
    dynamic::{Entries, Rpath, RunPath, Tag},
};
use tempfile::TempDir;

fn fixture(target: Target) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/binaries")
        .join(target.to_string())
}

struct Workspace {
    _temp: TempDir,
    root: PathBuf,
    config: Config,
}

impl Workspace {
    fn new(target: Target, seed: &str) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let input = root.join("input");
        fs::create_dir(&input).unwrap();
        for entry in fs::read_dir(fixture(target)).unwrap() {
            let entry = entry.unwrap();
            fs::copy(entry.path(), input.join(entry.file_name())).unwrap();
        }
        let config = Config::merge(
            &Preset::flat().unwrap(),
            None,
            ConfigPatch {
                target: Some(target),
                output: Some(root.join("bundle")),
                seeds: Some(vec![Seed {
                    path: input.join(seed),
                    role: None,
                    destination: None,
                }]),
                search_roots: Some(vec![input]),
                ..Default::default()
            },
            &root,
        )
        .unwrap();
        Self {
            _temp: temp,
            root,
            config,
        }
    }

    fn input(&self, name: &str) -> PathBuf {
        self.root.join("input").join(name)
    }
    fn snapshot(&self) -> Vec<(PathBuf, Vec<u8>)> {
        let mut files: Vec<_> = fs::read_dir(self.root.join("input"))
            .unwrap()
            .map(|e| {
                let path = e.unwrap().path();
                let bytes = fs::read(&path).unwrap();
                (path, bytes)
            })
            .collect();
        files.sort();
        files
    }
    fn standalone(&self, output: PathBuf) -> Config {
        Config::merge(
            &Preset::flat().unwrap(),
            None,
            ConfigPatch {
                target: Some(self.config.target),
                output: Some(output),
                ..Default::default()
            },
            &self.root,
        )
        .unwrap()
    }
}

fn set_paths(path: &Path, inherited: bool, paths: &str) {
    let mut bin = elf::Binary::parse(path).unwrap();
    bin.remove_dynamic_entries_by_tag(Tag::RPATH);
    bin.remove_dynamic_entries_by_tag(Tag::RUNPATH);
    if inherited {
        bin.add_dynamic_entry(&Rpath::new(paths));
    } else {
        bin.add_dynamic_entry(&RunPath::new(paths));
    }
    bin.write(path);
}

#[test]
fn elf_soname_distinguishes_interpreted_library_from_pie() {
    use crate::model::FileRole;
    use lief::elf::dynamic::SharedObject;
    let ws = Workspace::new(Target::LinuxArm64, "fixture");
    let path = ws.input("fixture");
    let mut bytes = fs::read(&path).unwrap();
    // Static inspection only: change ET_EXEC to ET_DYN while retaining PT_INTERP.
    bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
    fs::write(&path, bytes).unwrap();
    let inspect = || LiefBackend.inspect(&path, ws.config.target).unwrap();
    assert_eq!(inspect().role, FileRole::Executable);
    let mut binary = elf::Binary::parse(&path).unwrap();
    binary.add_dynamic_entry(&SharedObject::new("libqt-style.so.1"));
    binary.write(&path);
    let binary = elf::Binary::parse(&path).unwrap();
    assert!(!binary.interpreter().is_empty());
    assert_eq!(inspect().role, FileRole::Library);
}

#[test]
fn deterministic_closure_relocates_and_check_detects_missing_and_leaked_members() {
    let ws = Workspace::new(Target::LinuxArm64, "liba.so");
    let snapshot = ws.snapshot();
    let p = plan(&ws.config).unwrap();
    assert_eq!(
        p.to_json().unwrap(),
        plan(&ws.config).unwrap().to_json().unwrap()
    );
    assert_eq!(
        p.files
            .iter()
            .map(|f| f.destination.as_str())
            .collect::<Vec<_>>(),
        ["liba.so", "libb.so.1", "libc-fixture.so.1"]
    );
    assert!(
        p.files[0].imports.iter().any(|i| i.name == "libc.so.6"
            && matches!(i.resolution, DependencyResolution::System { .. }))
    );
    assert!(!ws.config.output.exists());
    apply(&p).unwrap();
    for file in &p.files {
        let metadata = LiefBackend
            .inspect(&ws.config.output.join(&file.destination), p.target)
            .unwrap();
        assert!(metadata.rpath.is_empty());
        assert_eq!(metadata.runpath, Some(vec!["$ORIGIN".into()]));
    }
    assert_eq!(ws.snapshot(), snapshot);
    let moved = ws.root.join("moved");
    fs::rename(&ws.config.output, &moved).unwrap();
    let config = ws.standalone(moved.clone());
    assert!(check(&config).unwrap().success());
    fs::copy(moved.join("libc-fixture.so.1"), moved.join("libc.so.6")).unwrap();
    assert!(!check(&config).unwrap().success());
    fs::remove_file(moved.join("libc.so.6")).unwrap();
    fs::remove_file(moved.join("libc-fixture.so.1")).unwrap();
    let report = check(&config).unwrap();
    assert!(!report.success());
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.dependency.as_deref() == Some("libc-fixture.so.1"))
    );
}

#[test]
fn empty_search_path_entries_are_skipped_with_a_warning_and_dropped() {
    for rpath in [false, true] {
        let mut ws = Workspace::new(Target::LinuxArm64, "liba.so");
        set_paths(&ws.input("liba.so"), rpath, "/build-only/lib:");
        // Nothing is searched, not even the current directory.
        let roots = std::mem::take(&mut ws.config.search_roots);
        let error = plan(&ws.config).unwrap_err();
        assert!(
            error
                .diagnostic
                .message
                .contains("required dependency not found")
        );
        assert!(error.diagnostic.attempted_paths.is_empty());
        ws.config.search_roots = roots;

        let p = plan(&ws.config).unwrap();
        let warnings: Vec<_> = p
            .warnings
            .iter()
            .filter(|w| w.message.contains("empty ELF search path entry"))
            .collect();
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].severity, crate::model::Severity::Warning);
        assert_eq!(warnings[0].binary, Some(ws.input("liba.so")));

        apply(&p).unwrap();
        let staged = ws.config.output.join("liba.so");
        let metadata = LiefBackend.inspect(&staged, p.target).unwrap();
        assert!(metadata.rpath.is_empty());
        assert_eq!(metadata.runpath, Some(vec!["$ORIGIN".into()]));

        // A finished bundle must not search the current directory.
        set_paths(&staged, false, "$ORIGIN:");
        assert!(!check(&ws.config).unwrap().success());
    }
}

#[test]
fn loader_context_inherits_rpath_but_not_runpath_and_preserves_root_order() {
    let mut ws = Workspace::new(Target::LinuxArm64, "liba.so");
    let libs = ws.root.join("libs");
    let fallback = ws.root.join("fallback");
    fs::create_dir(&libs).unwrap();
    fs::create_dir(&fallback).unwrap();
    for name in ["libb.so.1", "libc-fixture.so.1"] {
        fs::rename(ws.input(name), libs.join(name)).unwrap();
        fs::copy(libs.join(name), fallback.join(name)).unwrap();
    }
    set_paths(&libs.join("libb.so.1"), false, "/unmapped");
    // No RUNPATH on B: inherit A's RPATH.
    let mut b = elf::Binary::parse(libs.join("libb.so.1")).unwrap();
    b.remove_dynamic_entries_by_tag(Tag::RUNPATH);
    b.write(libs.join("libb.so.1"));
    ws.config.search_roots.clear();
    set_paths(&ws.input("liba.so"), true, "$ORIGIN/../libs");
    assert_eq!(plan(&ws.config).unwrap().files.len(), 3);
    set_paths(&ws.input("liba.so"), false, "$ORIGIN/../libs");
    assert!(plan(&ws.config).is_err(), "RUNPATH must not be inherited");
    // Explicit roots supply the missing indirect dependency. With no valid
    // embedded path, the first explicit root must win.
    set_paths(&ws.input("liba.so"), false, "/build-only");
    ws.config.search_roots = vec![fallback.clone(), libs.clone()];
    let p = plan(&ws.config).unwrap();
    assert!(
        p.files
            .iter()
            .filter(|f| f.destination != "liba.so")
            .all(|f| f.source.starts_with(&fallback))
    );
    // Mapped absolute target directory precedes fallback roots.
    ws.config.path_mappings.push(PathMapping {
        target_prefix: "/build-only".into(),
        host_root: libs.clone(),
    });
    assert_eq!(
        plan(&ws.config)
            .unwrap()
            .files
            .iter()
            .find(|f| f.destination == "libb.so.1")
            .unwrap()
            .source,
        libs.join("libb.so.1")
    );
}

#[test]
fn unmapped_absolute_elf_lookup_paths_are_discarded() {
    let ws = Workspace::new(Target::LinuxArm64, "liba.so");
    for inherited in [false, true] {
        set_paths(
            &ws.input("liba.so"),
            inherited,
            "/build/../lib:/usr/local//lib",
        );
        assert_eq!(plan(&ws.config).unwrap().files.len(), 3);
    }
}

#[test]
fn cycle_and_alias_resolve_one_canonical_file() {
    let ws = Workspace::new(Target::LinuxArm64, "liba.so");
    // Add a back-edge using a real fixture. The metadata-only cycle is not loaded.
    let c_path = ws.input("libc-fixture.so.1");
    let mut c = elf::Binary::parse(&c_path).unwrap();
    c.add_library("liba.so");
    c.add_library("alias-b.so");
    c.write(&c_path);
    #[cfg(unix)]
    std::os::unix::fs::symlink("libb.so.1", ws.input("alias-b.so")).unwrap();
    #[cfg(windows)]
    {
        // On Windows test the cycle without requiring symlink privileges.
        let mut c = elf::Binary::parse(&c_path).unwrap();
        c.remove_library("alias-b.so");
        c.write(&c_path);
    }
    let p = plan(&ws.config).unwrap();
    assert_eq!(p.files.len(), 3);
    #[cfg(unix)]
    assert!(
        p.files
            .iter()
            .find(|f| f.destination == "libc-fixture.so.1")
            .unwrap()
            .edits
            .imports
            .iter()
            .any(|e| e.old_name == "alias-b.so" && e.new_name == "libb.so.1")
    );
    apply(&p).unwrap();
    assert!(
        check(&ws.standalone(ws.config.output.clone()))
            .unwrap()
            .success()
    );
}

#[test]
fn rejects_target_floor_missing_and_conflicting_sources() {
    let mut ws = Workspace::new(Target::LinuxArm64, "fixture");
    ws.config.target = Target::LinuxX64;
    assert!(plan(&ws.config).is_err());
    ws.config.target = Target::LinuxArm64;
    ws.config.policy.glibc_floor = "2.16".into();
    let error = plan(&ws.config).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::PolicyViolation, "{error}");
    ws.config.policy.glibc_floor = "2.35".into();
    let other = ws.root.join("other");
    fs::create_dir(&other).unwrap();
    fs::copy(ws.input("liba.so"), other.join("liba.so")).unwrap();
    ws.config.seeds.push(Seed {
        path: other.join("liba.so"),
        role: None,
        destination: None,
    });
    assert!(plan(&ws.config).is_err());
    ws.config.seeds.pop();
    fs::remove_file(ws.input("libc-fixture.so.1")).unwrap();
    let error = plan(&ws.config).unwrap_err();
    assert_eq!(
        error.diagnostic.dependency.as_deref(),
        Some("libc-fixture.so.1")
    );
}

#[test]
fn policy_overrides_soft_but_not_hard_exclusions() {
    let mut ws = Workspace::new(Target::LinuxArm64, "liba.so");
    ws.config.policy.exclude.push("libb.so.*".into());
    let p = plan(&ws.config).unwrap();
    assert_eq!(p.files.len(), 1);
    assert!(
        p.files[0].imports.iter().any(|i| i.name == "libb.so.1"
            && matches!(i.resolution, DependencyResolution::System { .. }))
    );
    ws.config.policy.include.push("libc.so.6".into());
    let p = plan(&ws.config).unwrap();
    assert!(
        p.files[0].imports.iter().any(|i| i.name == "libc.so.6"
            && matches!(i.resolution, DependencyResolution::System { .. }))
    );
    ws.config.policy.include.push("libb.so.1".into());
    assert!(
        plan(&ws.config).is_err(),
        "overlapping include and exclude overrides"
    );
}

#[test]
fn soft_system_exclusion_warns_about_local_candidate() {
    let ws = Workspace::new(Target::LinuxArm64, "liba.so");
    let entry = ws.input("liba.so");
    let mut binary = elf::Binary::parse(&entry).unwrap();
    binary.add_library("libstdc++.so.6");
    binary.write(&entry);
    let local = ws.input("libstdc++.so.6");
    fs::copy(ws.input("libc-fixture.so.1"), &local).unwrap();
    fs::copy(ws.input("libc-fixture.so.1"), ws.input("libc.so.6")).unwrap();
    let bundle = plan(&ws.config).unwrap();
    assert_eq!(bundle.files.len(), 3);
    assert!(bundle.warnings.iter().any(|warning| {
        warning.dependency.as_deref() == Some("libstdc++.so.6")
            && warning.message.contains(&local.display().to_string())
            && warning.message.contains("policy.include")
    }));
    assert!(
        !bundle
            .warnings
            .iter()
            .any(|warning| warning.dependency.as_deref() == Some("libc.so.6"))
    );
}

#[test]
fn two_files_for_one_library_name_are_a_conflict() {
    let ws = Workspace::new(Target::LinuxArm64, "liba.so");
    let other = ws.root.join("other");
    fs::create_dir(&other).unwrap();
    let name = "libc-fixture.so.1";
    fs::copy(ws.input(name), other.join(name)).unwrap();
    // This importer finds the copy, and the other one the original.
    let mut importer = elf::Binary::parse(ws.input("liba.so")).unwrap();
    importer.add_library(name);
    importer.write(ws.input("liba.so"));
    set_paths(&ws.input("liba.so"), false, "$ORIGIN/../other");
    let error = plan(&ws.config).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Conflict, "{error}");
    assert!(
        error.to_string().contains("conflicting resolutions"),
        "{error}"
    );
}

#[test]
fn unsafe_planned_search_path_is_an_invalid_plan() {
    let ws = Workspace::new(Target::LinuxArm64, "liba.so");
    let mut p = plan(&ws.config).unwrap();
    p.files[0].edits.lookup_paths = Some(vec!["$ORIGIN/..".into()]);
    let error = apply(&p).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidPlan, "{error}");
    assert!(error.to_string().contains("escapes bundle"), "{error}");
}

#[test]
fn apply_refuses_stale_unsafe_existing_and_unverifiable_edit_without_mutating_sources() {
    let ws = Workspace::new(Target::LinuxArm64, "liba.so");
    let p = plan(&ws.config).unwrap();
    let snapshot = ws.snapshot();
    let mut unsafe_plan = p.clone();
    unsafe_plan.files[0].destination = "../escape".into();
    assert!(apply(&unsafe_plan).is_err());
    fs::create_dir(&ws.config.output).unwrap();
    assert!(apply(&p).is_err());
    assert!(plan(&ws.config).is_err());
    fs::remove_dir(&ws.config.output).unwrap();
    let mut bad = p.clone();
    bad.files[0].edits = Edits {
        self_identity: Some("wrong-soname.so".into()),
        ..bad.files[0].edits.clone()
    };
    bad.files[1].edits.self_identity = Some("another-wrong-soname.so".into());
    let message = apply(&bad).unwrap_err().to_string();
    assert!(message.contains("wrong-soname.so"), "{message}");
    assert!(message.contains("another-wrong-soname.so"), "{message}");
    assert!(message.contains("binary: liba.so"), "{message}");
    assert!(message.contains("binary: libb.so.1"), "{message}");
    assert!(!message.contains(".libferry-"), "{message}");
    assert!(!ws.config.output.exists());
    assert_eq!(ws.snapshot(), snapshot);
    // A write that no longer matches the planned edit must fail.
    let mut unsupported = p.clone();
    unsupported.files[0]
        .edits
        .imports
        .push(crate::model::ImportRename {
            old_name: "does-not-exist.so".into(),
            new_name: "new.so".into(),
            kind: crate::model::ImportKind::Normal,
        });
    let error = apply(&unsupported).unwrap_err().to_string();
    assert!(error.contains("binary: liba.so"), "{error}");
    assert!(!error.contains(".libferry-"), "{error}");
    assert!(!ws.config.output.exists());
    assert_eq!(ws.snapshot(), snapshot);
    let changed_path = ws.input("libb.so.1");
    let mut changed = fs::read(&changed_path).unwrap();
    changed.push(0);
    fs::write(&changed_path, changed).unwrap();
    let after_drift = ws.snapshot();
    assert!(apply(&p).is_err());
    assert!(!ws.config.output.exists());
    assert_eq!(ws.snapshot(), after_drift);
    assert_eq!(
        fs::read_dir(&ws.root).unwrap().count(),
        1,
        "temporary siblings must be cleaned"
    );
}

#[test]
fn standalone_rejects_floor_malformed_empty_and_nonrelative_paths() {
    let ws = Workspace::new(Target::LinuxArm64, "fixture");
    apply(&plan(&ws.config).unwrap()).unwrap();
    let mut config = ws.standalone(ws.config.output.clone());
    config.policy.glibc_floor = "2.16".into();
    assert!(!check(&config).unwrap().success());
    config.policy.glibc_floor = "2.35".into();
    set_paths(&config.output.join("liba.so"), false, "/build-only");
    assert!(!check(&config).unwrap().success());
    fs::write(config.output.join("liba.so"), b"not ELF").unwrap();
    assert!(!check(&config).unwrap().success());
    fs::remove_dir_all(&config.output).unwrap();
    fs::create_dir(&config.output).unwrap();
    assert!(!check(&config).unwrap().success());
}

#[test]
fn trusted_relocated_fixture_loads_on_matching_linux() {
    let target = if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        Target::LinuxArm64
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        Target::LinuxX64
    } else {
        eprintln!("SKIP native ELF load: requires matching Linux target (use Docker on macOS)");
        return;
    };
    let ws = Workspace::new(target, "fixture");
    apply(&plan(&ws.config).unwrap()).unwrap();
    let moved = ws.root.join("moved");
    fs::rename(&ws.config.output, &moved).unwrap();
    fs::remove_dir_all(ws.root.join("input")).unwrap();
    let output = Command::new(moved.join("fixture"))
        .current_dir(&ws.root)
        .env_remove("LD_LIBRARY_PATH")
        .env_remove("LD_PRELOAD")
        .env_remove("LD_AUDIT")
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output);
    assert!(String::from_utf8_lossy(&output.stdout).contains("libferry fixture"));
}

#[test]
fn elf_backend_reports_imports_versions_and_reparses_edits() {
    let ws = Workspace::new(Target::LinuxArm64, "fixture");
    let path = ws.input("liba.so");
    let before = LiefBackend.inspect(&path, ws.config.target).unwrap();
    assert_eq!(before.self_identity.as_deref(), Some("liba.so"));
    assert!(
        before
            .imports
            .iter()
            .any(|i| i.name == "libc.so.6" && !i.version_requirements.is_empty())
    );
    assert!(before.imported_symbols.iter().any(|i| i.contains("puts")));
    let edits = Edits {
        lookup_paths: Some(vec!["$ORIGIN".into()]),
        ..Default::default()
    };
    LiefBackend.edit(&path, ws.config.target, &edits).unwrap();
    let after = LiefBackend.inspect(&path, ws.config.target).unwrap();
    assert_eq!(before.imports, after.imports);
    assert_eq!(before.imported_symbols, after.imported_symbols);
    assert_eq!(after.runpath, Some(vec!["$ORIGIN".into()]));
    let c_path = ws.input("libc-fixture.so.1");
    let mut bin = elf::Binary::parse(&c_path).unwrap();
    // Check that a backend can add RUNPATH, not just replace an existing one.
    assert!(
        !bin.dynamic_entries()
            .any(|e| matches!(e, Entries::RunPath(_)))
    );
    bin.write(&c_path);
    LiefBackend.edit(&c_path, ws.config.target, &edits).unwrap();
    assert_eq!(
        LiefBackend
            .inspect(&c_path, ws.config.target)
            .unwrap()
            .runpath,
        Some(vec!["$ORIGIN".into()])
    );
}

#[test]
fn plan_rejects_hard_glibc_real_filename_and_protects_source_root() {
    let mut ws = Workspace::new(Target::LinuxArm64, "liba.so");
    fs::copy(ws.input("liba.so"), ws.input("libc-2.35.so")).unwrap();
    ws.config.seeds[0].path = ws.input("libc-2.35.so");
    assert!(
        plan(&ws.config).is_err(),
        "glibc's versioned real filename is hard-excluded too"
    );
    ws.config.seeds[0].path = ws.input("liba.so");
    ws.config.output = ws.input("nested-output");
    assert!(plan(&ws.config).is_err());
}

#[test]
fn saved_plan_does_not_require_unused_search_roots_at_apply_time() {
    let mut ws = Workspace::new(Target::LinuxArm64, "liba.so");
    let unused = ws.root.join("unused");
    fs::create_dir(&unused).unwrap();
    ws.config.search_roots.push(unused.clone());
    let p = plan(&ws.config).unwrap();
    fs::remove_dir(&unused).unwrap();
    apply(&p).unwrap();
}

#[test]
fn path_containing_needed_is_resolved_only_via_declared_target_context() {
    let mut ws = Workspace::new(Target::LinuxArm64, "liba.so");
    let mut a = elf::Binary::parse(ws.input("liba.so")).unwrap();
    for entry in a.dynamic_entries() {
        if let Entries::Library(mut lib) = entry
            && lib.name() == "libb.so.1"
        {
            lib.set_name("/target/lib/libb.so.1");
        }
    }
    for mut requirement in a.symbols_version_requirement() {
        if requirement.name() == "libb.so.1" {
            requirement.set_name("/target/lib/libb.so.1");
        }
    }
    a.write(ws.input("liba.so"));
    assert!(
        plan(&ws.config).is_err(),
        "absolute DT_NEEDED cannot fall back to basename roots"
    );
    ws.config.path_mappings.push(PathMapping {
        target_prefix: "/target/lib".into(),
        host_root: ws.root.join("input"),
    });
    let p = plan(&ws.config).unwrap();
    assert_eq!(p.files.len(), 3);
    assert!(
        p.files[0]
            .edits
            .imports
            .iter()
            .any(|e| e.old_name == "/target/lib/libb.so.1" && e.new_name == "libb.so.1")
    );
    apply(&p).unwrap();
    assert!(
        check(&ws.standalone(ws.config.output.clone()))
            .unwrap()
            .success()
    );
}

#[test]
fn glibc_policy_is_architecture_aware_within_reviewed_floor() {
    let ws = Workspace::new(Target::LinuxArm64, "liba.so");
    // A version mentioned in an ARM64 input but absent from the reviewed
    // ARM64 glibc version set is not valid merely because it is <= 2.35.
    let path = ws.input("liba.so");
    let mut bytes = fs::read(&path).unwrap();
    let at = bytes
        .windows(b"GLIBC_2.17".len())
        .position(|w| w == b"GLIBC_2.17")
        .unwrap();
    bytes[at..at + b"GLIBC_2.19".len()].copy_from_slice(b"GLIBC_2.19");
    fs::write(&path, bytes).unwrap();
    assert!(plan(&ws.config).is_err());
}

#[test]
fn read_only_inputs_can_be_staged_and_edited_without_changing_sources() {
    use crate::config::RenameMode;
    let mut ws = Workspace::new(Target::LinuxArm64, "fixture");
    ws.config.rename.mode = RenameMode::Suffix;
    ws.config.rename.suffix = Some("-test".into());
    let snapshot = ws.snapshot();
    for (path, _) in &snapshot {
        let mut permissions = fs::metadata(path).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(path, permissions).unwrap();
    }
    let bundle = plan(&ws.config).unwrap();
    apply(&bundle).unwrap();
    assert!(check(&ws.config).unwrap().success());
    for (path, _) in &snapshot {
        assert!(fs::metadata(path).unwrap().permissions().readonly());
    }
    assert_eq!(ws.snapshot(), snapshot);
    for file in &bundle.files {
        let permissions = fs::metadata(ws.config.output.join(&file.destination))
            .unwrap()
            .permissions();
        assert!(!permissions.readonly());
        #[cfg(unix)]
        if file.role == crate::model::FileRole::Executable {
            use std::os::unix::fs::PermissionsExt;
            assert_ne!(permissions.mode() & 0o100, 0);
        }
    }
}

#[test]
fn backend_reports_read_only_write_error_before_metadata_verification() {
    let ws = Workspace::new(Target::LinuxArm64, "liba.so");
    let path = ws.input("liba.so");
    let bytes = fs::read(&path).unwrap();
    let mut permissions = fs::metadata(&path).unwrap().permissions();
    permissions.set_readonly(true);
    fs::set_permissions(&path, permissions).unwrap();
    let error = LiefBackend
        .edit(
            &path,
            ws.config.target,
            &Edits {
                lookup_paths: Some(vec!["$ORIGIN".into()]),
                ..Default::default()
            },
        )
        .unwrap_err();
    assert!(error.to_string().contains("write ELF"), "{error}");
    assert_eq!(fs::read(path).unwrap(), bytes);
}

#[test]
fn checking_unparseable_members_reports_inspection_error_not_empty_bundle() {
    let ws = Workspace::new(Target::LinuxArm64, "liba.so");
    fs::create_dir(&ws.config.output).unwrap();
    fs::write(ws.config.output.join("broken.so"), b"not an ELF file").unwrap();
    let report = check(&ws.config).unwrap();
    assert!(!report.success());
    assert_eq!(report.findings.len(), 1, "{report:?}");
    assert!(
        report.findings[0]
            .binary
            .as_ref()
            .unwrap()
            .ends_with("broken.so")
    );
}

#[test]
fn elf_musl_detection_does_not_reject_unrelated_names() {
    let ws = Workspace::new(Target::LinuxArm64, "liba.so");
    let path = ws.input("liba.so");
    let mut bin = elf::Binary::parse(&path).unwrap();
    bin.add_library("libmusly.so.1");
    bin.write(&path);
    assert!(LiefBackend.inspect(&path, ws.config.target).is_ok());
    for musl in ["libc.musl-aarch64.so.1", "ld-musl-aarch64.so.1"] {
        let mut bin = elf::Binary::parse(&path).unwrap();
        bin.add_library(musl);
        bin.write(&path);
        let error = LiefBackend.inspect(&path, ws.config.target).unwrap_err();
        assert!(error.to_string().contains(musl));
        let mut bin = elf::Binary::parse(&path).unwrap();
        bin.remove_library(musl);
        bin.write(&path);
    }
}

#[test]
fn data_directory_expands_and_checks_nested_files() {
    use crate::config::{Extra, ExtraKind};
    let mut ws = Workspace::new(Target::LinuxX64, "fixture");
    let data = ws.root.join("data");
    fs::create_dir_all(data.join("nested")).unwrap();
    fs::write(data.join("a.txt"), b"a").unwrap();
    fs::write(data.join("nested/b.txt"), b"b").unwrap();
    ws.config.extras.push(Extra {
        source: data.clone(),
        kind: ExtraKind::Data,
        destination: "share/data".into(),
    });
    let bundle = plan(&ws.config).unwrap();
    assert!(
        bundle
            .files
            .iter()
            .any(|f| f.destination == "share/data/a.txt")
    );
    assert!(
        bundle
            .files
            .iter()
            .any(|f| f.destination == "share/data/nested/b.txt")
    );
    apply(&bundle).unwrap();
    assert_eq!(
        fs::read(ws.config.output.join("share/data/nested/b.txt")).unwrap(),
        b"b"
    );
    assert!(check(&ws.config).unwrap().success());
    fs::remove_dir_all(&data).unwrap();
    assert!(check(&ws.config).unwrap().success());
    assert!(
        plan(&ws.config)
            .unwrap_err()
            .to_string()
            .contains(&data.display().to_string())
    );
    fs::create_dir(&data).unwrap();
    assert!(plan(&ws.config).unwrap_err().to_string().contains("empty"));
}

#[test]
fn data_directory_rejects_collisions_and_unsafe_names() {
    use crate::config::{Extra, ExtraKind};
    let mut ws = Workspace::new(Target::LinuxX64, "fixture");
    let data = ws.root.join("data");
    fs::create_dir(&data).unwrap();
    fs::write(data.join("a.txt"), b"a").unwrap();
    ws.config.extras.push(Extra {
        source: data.clone(),
        kind: ExtraKind::Data,
        destination: "share/data".into(),
    });
    ws.config.extras.push(Extra {
        source: data.join("a.txt"),
        kind: ExtraKind::Data,
        destination: "share/data/a.txt".into(),
    });
    assert!(
        plan(&ws.config)
            .unwrap_err()
            .to_string()
            .contains("conflicting extra destination")
    );
    ws.config.extras.pop();
    #[cfg(unix)]
    {
        fs::write(data.join("bad\\name"), b"bad").unwrap();
        assert!(plan(&ws.config).unwrap_err().to_string().contains("unsafe"));
    }
}

#[cfg(unix)]
#[test]
fn data_directory_rejects_symlinks_with_path() {
    use crate::config::{Extra, ExtraKind};
    let mut ws = Workspace::new(Target::LinuxX64, "fixture");
    let data = ws.root.join("data");
    fs::create_dir(&data).unwrap();
    let link = data.join("link");
    std::os::unix::fs::symlink("missing", &link).unwrap();
    ws.config.extras.push(Extra {
        source: data,
        kind: ExtraKind::Data,
        destination: "share/data".into(),
    });
    let error = plan(&ws.config).unwrap_err().to_string();
    assert!(
        error.contains("symlink") && error.contains(&link.display().to_string()),
        "{error}"
    );
}

#[cfg(unix)]
#[test]
fn origin_follows_symlinked_executables_but_not_libraries() {
    use std::os::unix::fs::symlink;
    for target in [Target::LinuxArm64, Target::LinuxX64] {
        let mut ws = Workspace::new(target, "fixture");
        ws.config.search_roots.clear();
        for name in ["fixture", "liba.so", "libb.so.1"] {
            let edits = Edits {
                lookup_paths: Some(vec!["$ORIGIN".into()]),
                ..Default::default()
            };
            LiefBackend.edit(&ws.input(name), target, &edits).unwrap();
        }
        let link = ws.root.join("link");
        fs::create_dir(&link).unwrap();
        for name in ["fixture", "liba.so"] {
            symlink(ws.input(name), link.join(name)).unwrap();
        }
        // glibc reads /proc/self/exe for the program, but expands $ORIGIN in a
        // library from the path it was opened by.
        ws.config.seeds[0].path = link.join("liba.so");
        let error = plan(&ws.config).unwrap_err();
        assert_eq!(error.diagnostic.attempted_paths, [link.join("libb.so.1")]);
        ws.config.seeds[0].path = link.join("fixture");
        assert_eq!(plan(&ws.config).unwrap().files.len(), 4);
    }
}

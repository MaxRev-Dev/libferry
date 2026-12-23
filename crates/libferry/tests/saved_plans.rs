//! Plans saved by the v0.3.0 command line must stay readable, and must not change
//! when they are saved again.
//!
//! The files in `fixtures/plans` are the unchanged output of `libferry plan` from the
//! v0.3.0 release for macOS, except that the working folder was replaced by `/work`.
//! The library of v0.3.0 wrote the files with `names` in their name, from plans made up
//! to have what the others lack: every setting, role, kind of import and editing method.
//! Do not regenerate any of them with a newer version.

use libferry::config::{ExtraKind, MachoIdentityStyle, RenameMode};
use libferry::model::{
    Abi, Architecture, BinaryFormat, CheckReport, DependencyResolution, Error, FileKind, FileRole,
    ImportKind, PeEditBackend, Severity, TargetOs,
};
use libferry::{Plan, Target};
use std::collections::BTreeSet;

const PLANS: [&str; 6] = [
    "linux-x64",
    "osx-arm64",
    "win-x64",
    "names-linux-arm64",
    "names-osx-x64",
    "names-win-x64",
];

/// The saved text, with host paths that are absolute on this system.
fn frozen(name: &str) -> String {
    let path = format!(
        "{}/tests/fixtures/plans/v0.3.0-{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    // A Windows checkout can have other line endings.
    let text = std::fs::read_to_string(path).unwrap().replace("\r\n", "\n");
    if cfg!(windows) {
        text.replace("\"/work/", "\"C:/work/")
    } else {
        text
    }
}

#[test]
fn plans_of_v0_3_0_are_read_and_saved_unchanged() {
    for name in PLANS {
        let text = frozen(name);
        let plan = Plan::from_json(&text).unwrap();
        assert!(name.ends_with(&plan.target.to_string()));
        assert_eq!(plan.to_json().unwrap(), text, "{name}");
    }
}

/// The names that v0.3.0 wrote for every variant, also those that no plan contains.
#[test]
fn names_of_v0_3_0_are_unchanged() {
    #[track_caller]
    fn check<T>(names: &[(T, &str)])
    where
        T: serde::Serialize + serde::de::DeserializeOwned + std::fmt::Debug + PartialEq,
    {
        for (value, name) in names {
            assert_eq!(serde_json::to_value(value).unwrap(), *name);
            assert_eq!(serde_json::from_value::<T>((*name).into()).unwrap(), *value);
        }
    }
    check(&[
        (Target::LinuxX64, "linux-x64"),
        (Target::LinuxArm64, "linux-arm64"),
        (Target::OsxX64, "osx-x64"),
        (Target::OsxArm64, "osx-arm64"),
        (Target::WinX64, "win-x64"),
        (Target::WinArm64, "win-arm64"),
    ]);
    check(&[
        (TargetOs::Linux, "linux"),
        (TargetOs::Macos, "macos"),
        (TargetOs::Windows, "windows"),
    ]);
    check(&[(Architecture::X64, "x64"), (Architecture::Arm64, "arm64")]);
    check(&[
        (Abi::Gnu, "gnu"),
        (Abi::Darwin, "darwin"),
        (Abi::Windows, "windows"),
    ]);
    check(&[
        (BinaryFormat::Elf, "elf"),
        (BinaryFormat::MachO, "mach_o"),
        (BinaryFormat::Pe, "pe"),
    ]);
    check(&[
        (FileRole::Library, "library"),
        (FileRole::Executable, "executable"),
        (FileRole::Plugin, "plugin"),
        (FileRole::Data, "data"),
    ]);
    check(&[(FileKind::Native, "native"), (FileKind::Data, "data")]);
    check(&[
        (ImportKind::Normal, "normal"),
        (ImportKind::Delay, "delay"),
        (ImportKind::Forward, "forward"),
        (ImportKind::Weak, "weak"),
        (ImportKind::ReExport, "re_export"),
        (ImportKind::Upward, "upward"),
    ]);
    check(&[
        (PeEditBackend::InPlace, "in_place"),
        (PeEditBackend::AppendedSection, "appended_section"),
        (PeEditBackend::SectionPadding, "section_padding"),
        (PeEditBackend::LiefRebuild, "lief_rebuild"),
    ]);
    check(&[(Severity::Warning, "warning"), (Severity::Error, "error")]);
    check(&[(ExtraKind::Data, "data"), (ExtraKind::Plugin, "plugin")]);
    check(&[
        (RenameMode::None, "none"),
        (RenameMode::Suffix, "suffix"),
        (RenameMode::Hash, "hash"),
    ]);
    check(&[
        (MachoIdentityStyle::LoaderRelative, "loader_relative"),
        (MachoIdentityStyle::Rpath, "rpath"),
    ]);
}

#[test]
fn check_report_of_v0_3_0_is_unchanged() {
    let report = CheckReport::new(vec![Error::new("broken").into_diagnostic()]);
    assert_eq!(
        serde_json::to_string(&report).unwrap(),
        r#"{"success":false,"findings":[{"severity":"error","message":"broken","target":null,"binary":null,"dependency":null,"attempted_paths":[]}]}"#
    );
}

/// The plans must stay useful as a record of the format.
#[test]
fn plans_of_v0_3_0_have_every_kind_of_decision() {
    let plans = PLANS.map(|name| Plan::from_json(&frozen(name)).unwrap());
    let files = || plans.iter().flat_map(|plan| &plan.files);
    let imports = || files().flat_map(|file| &file.imports);
    let kinds: BTreeSet<_> = imports().map(|import| import.kind).collect();
    assert_eq!(kinds.len(), 6);
    let has = |test: fn(&DependencyResolution) -> bool| imports().any(|i| test(&i.resolution));
    assert!(has(|r| matches!(r, DependencyResolution::Bundled { .. })));
    assert!(has(|r| matches!(r, DependencyResolution::System { .. })));
    assert!(has(|r| matches!(
        r,
        DependencyResolution::MissingWeak { .. }
    )));
    for method in [
        PeEditBackend::InPlace,
        PeEditBackend::AppendedSection,
        PeEditBackend::SectionPadding,
        PeEditBackend::LiefRebuild,
    ] {
        assert!(files().any(|file| file.edits.pe_backend == Some(method)));
    }
    assert!(files().any(|file| file.role == FileRole::Plugin));
    assert!(files().any(|file| file.replaces_macho_signature));
    assert!(
        plans
            .iter()
            .any(|plan| !plan.config.path_mappings.is_empty())
    );
    let warnings = || plans.iter().flat_map(|plan| &plan.warnings);
    assert!(warnings().any(|w| w.severity == Severity::Error && !w.attempted_paths.is_empty()));
}

#[test]
fn decisions_of_v0_3_0_keep_their_meaning() {
    let linux = Plan::from_json(&frozen("linux-x64")).unwrap();
    assert_eq!(linux.target, Target::LinuxX64);
    assert!(linux.config.omit_executable_search_path);
    let program = linux.files.iter().find(|f| f.destination == "bin/fixture");
    let program = program.unwrap();
    assert_eq!(program.role, FileRole::Executable);
    assert_eq!(program.edits.lookup_paths, Some(Vec::new()));
    let data = linux.files.iter().find(|f| f.kind == FileKind::Data);
    assert_eq!(data.unwrap().destination, "share/note.txt");
    let library = linux.files.iter().find(|f| f.destination == "lib/liba.so");
    let library = library.unwrap();
    assert!(library.imports.iter().any(|import| matches!(
        &import.resolution,
        DependencyResolution::Bundled { destination, .. }
            if destination.starts_with("lib/libb-") && destination.ends_with(".so.1")
    )));
    assert_eq!(library.edits.version_dependencies.len(), 1);

    let macos = Plan::from_json(&frozen("osx-arm64")).unwrap();
    assert!(macos.files.iter().all(|f| f.sign));
    assert!(macos.files.iter().all(|f| f.edits.select_slice.is_some()));

    let windows = Plan::from_json(&frozen("win-x64")).unwrap();
    let appended = Some(PeEditBackend::AppendedSection);
    let long = windows
        .files
        .iter()
        .filter(|f| f.edits.pe_backend == appended);
    assert_eq!(long.count(), 3);
}

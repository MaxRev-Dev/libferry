//! Plans saved by the v0.3.0 command line must stay readable, and must not change
//! when they are saved again.
//!
//! The files in `fixtures/plans` are the unchanged output of `libferry plan` from the
//! v0.3.0 release for macOS, except that the working folder was replaced by `/work`.
//! Do not regenerate them with a newer version.

use libferry::model::{DependencyResolution, FileKind, FileRole, PeEditBackend};
use libferry::{Plan, Target};

/// The saved text, with host paths that are absolute on this system.
fn frozen(rid: &str) -> String {
    let path = format!(
        "{}/tests/fixtures/plans/v0.3.0-{rid}.json",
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
    for rid in ["linux-x64", "osx-arm64", "win-x64"] {
        let text = frozen(rid);
        let plan = Plan::from_json(&text).unwrap();
        assert_eq!(plan.target.to_string(), rid);
        assert_eq!(plan.to_json().unwrap(), text, "{rid}");
    }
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

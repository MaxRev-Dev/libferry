//! Callers can tell failures apart without reading the message.

use libferry::config::{Config, ConfigPatch, Preset};
use libferry::{Error, ErrorKind, Plan, Target, apply, check, plan};
use std::{
    error::Error as _,
    fs, io,
    path::{Path, PathBuf},
};
use tempfile::TempDir;

struct Workspace {
    _temp: TempDir,
    root: PathBuf,
}

impl Workspace {
    /// Copies the binaries of one target to `input` in a temporary folder.
    fn new(rid: &str) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        fs::create_dir(root.join("input")).unwrap();
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/binaries")
            .join(rid);
        for entry in fs::read_dir(fixtures).unwrap() {
            let entry = entry.unwrap();
            fs::copy(entry.path(), root.join("input").join(entry.file_name())).unwrap();
        }
        Self { _temp: temp, root }
    }

    fn input(&self, name: &str) -> PathBuf {
        self.root.join("input").join(name)
    }

    fn config(&self, target: &str, seed: &str, more: &str) -> Result<Config, Error> {
        let text = format!(
            "schema_version = 1\ntarget = '{target}'\noutput = 'bundle'\nsearch_roots = ['input']\n{more}\n[[seeds]]\npath = 'input/{seed}'"
        );
        let file = ConfigPatch::from_toml(&text, &self.root)?;
        Config::merge(
            &Preset::flat()?,
            Some(file),
            ConfigPatch::default(),
            &self.root,
        )
    }

    fn plan(&self, target: &str, seed: &str, more: &str) -> Result<Plan, Error> {
        plan(&self.config(target, seed, more)?)
    }

    /// Points one data directory of a 64-bit PE file at `bytes` after its end.
    fn add_directory(&self, name: &str, index: usize, bytes: &[u8]) {
        let mut file = fs::read(self.input(name)).unwrap();
        file.resize(file.len().next_multiple_of(8), 0);
        let end = file.len() as u32;
        file.extend(bytes);
        let header = u32::from_le_bytes(file[0x3c..0x40].try_into().unwrap()) as usize;
        let field = header + 24 + 112 + index * 8;
        file[field..field + 4].copy_from_slice(&end.to_le_bytes());
        file[field + 4..field + 8].copy_from_slice(&(bytes.len() as u32).to_le_bytes());
        fs::write(self.input(name), file).unwrap();
    }
}

#[track_caller]
fn assert_kind<T: std::fmt::Debug>(result: Result<T, Error>, kind: ErrorKind) -> Error {
    let error = result.unwrap_err();
    assert_eq!(error.kind(), kind, "{error}");
    error
}

#[test]
fn invalid_settings() {
    let ws = Workspace::new("linux-x64");
    let kind = ErrorKind::InvalidConfig;
    assert_kind("linux-musl-x64".parse::<Target>(), kind);
    assert_kind(ConfigPatch::from_toml("schema_version = 2", &ws.root), kind);
    assert_kind(Preset::from_toml("schema_version = 1"), kind);
    let layout = "[layout]\nlibrary_dir = '../lib'";
    assert_kind(ws.config("linux-x64", "liba.so", layout), kind);
    let mut config = ws.config("linux-x64", "liba.so", "").unwrap();
    config.seeds.clear();
    assert_kind(plan(&config), kind);
    config.layout.library_dir = "../lib".into();
    assert_kind(plan(&config), kind);
    assert_kind(check(&config), kind);
}

#[test]
fn missing_dependency_names_the_library_and_the_paths() {
    let ws = Workspace::new("linux-x64");
    fs::remove_file(ws.input("libb.so.1")).unwrap();
    let error = assert_kind(
        ws.plan("linux-x64", "liba.so", ""),
        ErrorKind::MissingDependency,
    );
    assert_eq!(error.io_kind(), None);
    let diagnostic = error.diagnostic();
    assert_eq!(diagnostic.dependency.as_deref(), Some("libb.so.1"));
    assert!(diagnostic.attempted_paths.contains(&ws.input("libb.so.1")));
    assert_eq!(error.to_string(), diagnostic.to_string());
}

#[cfg(unix)]
#[test]
fn a_link_to_a_missing_library_is_a_missing_dependency() {
    for (rid, seed, library) in [
        ("linux-x64", "liba.so", "libb.so.1"),
        ("osx-x64", "liba.dylib", "libb.1.dylib"),
    ] {
        let ws = Workspace::new(rid);
        let path = ws.input(library);
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink("missing", &path).unwrap();
        let error = assert_kind(ws.plan(rid, seed, ""), ErrorKind::MissingDependency);
        assert_eq!(error.diagnostic().attempted_paths, [path]);
        let dependency = error.diagnostic().dependency.as_deref().unwrap();
        assert!(dependency.ends_with(library), "{dependency}");
        assert!(error.to_string().contains("symbolic link"), "{error}");
    }
}

#[test]
fn unusable_inputs() {
    let ws = Workspace::new("linux-x64");
    let error = assert_kind(ws.plan("linux-x64", "absent.so", ""), ErrorKind::Io);
    assert_eq!(error.io_kind(), Some(io::ErrorKind::NotFound));
    let cause = error.source().unwrap().downcast_ref::<io::Error>();
    assert_eq!(cause.unwrap().kind(), io::ErrorKind::NotFound);
    fs::write(ws.input("text.so"), "text").unwrap();
    let kind = ErrorKind::UnsupportedInput;
    assert_kind(ws.plan("linux-x64", "text.so", ""), kind);
    assert_kind(ws.plan("linux-arm64", "liba.so", ""), kind);
    fs::copy(ws.input("liba.so"), ws.input("libc.so.6")).unwrap();
    let kind = ErrorKind::PolicyViolation;
    assert_kind(ws.plan("linux-x64", "libc.so.6", ""), kind);
}

#[cfg(unix)]
#[test]
fn unreadable_input_is_not_a_damaged_one() {
    use std::os::unix::fs::PermissionsExt;
    for (rid, seed) in [
        ("linux-x64", "liba.so"),
        ("osx-x64", "liba.dylib"),
        ("win-x64", "a.dll"),
    ] {
        let ws = Workspace::new(rid);
        let path = ws.input(seed);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o0)).unwrap();
        if fs::File::open(&path).is_ok() {
            return; // The administrator can read everything.
        }
        let error = assert_kind(ws.plan(rid, seed, ""), ErrorKind::Io);
        assert_eq!(error.io_kind(), Some(io::ErrorKind::PermissionDenied));
        let cause = error.source().expect("the I/O error is the source");
        let cause = cause.downcast_ref::<io::Error>().unwrap();
        assert_eq!(
            cause.raw_os_error(),
            fs::File::open(&path).unwrap_err().raw_os_error()
        );
        assert!(error.to_string().contains(&cause.to_string()), "{error}");
        assert!(!error.to_string().contains("cannot parse"), "{error}");
    }
}

#[test]
fn two_files_for_one_destination() {
    let ws = Workspace::new("linux-x64");
    let seed = "[[seeds]]\npath = 'input/libb.so.1'\ndestination = 'liba.so'";
    assert_kind(ws.plan("linux-x64", "liba.so", seed), ErrorKind::Conflict);
}

#[test]
fn output_that_exists_or_overlaps_the_inputs() {
    let ws = Workspace::new("linux-x64");
    let kind = ErrorKind::InvalidOutput;
    let mut config = ws.config("linux-x64", "liba.so", "").unwrap();
    let saved = plan(&config).unwrap();
    assert_kind(saved.save(&ws.input("plan.json")), kind);
    fs::create_dir(ws.root.join("bundle")).unwrap();
    assert_kind(plan(&config), kind);
    assert_kind(apply(&saved), kind);
    config.output = ws.input("bundle");
    assert_kind(plan(&config), kind);
}

#[test]
fn output_that_does_not_end_in_a_name() {
    let ws = Workspace::new("linux-x64");
    let mut config = ws.config("linux-x64", "liba.so", "").unwrap();
    let saved = plan(&config).unwrap();
    config.output = ws.root.join("input/..");
    for result in [
        saved.save(Path::new("..")),
        saved.save(&ws.root.join("input/..")),
        plan(&config).map(|_| ()),
    ] {
        let error = assert_kind(result, ErrorKind::InvalidOutput);
        assert!(!error.to_string().contains("UTF-8"), "{error}");
    }
}

#[test]
fn changed_and_deleted_sources() {
    let ws = Workspace::new("linux-x64");
    let saved = ws.plan("linux-x64", "liba.so", "").unwrap();
    let source = ws.input("libb.so.1");
    let original = fs::read(&source).unwrap();
    fs::write(&source, [&original[..], b"changed"].concat()).unwrap();
    let error = assert_kind(apply(&saved), ErrorKind::ChangedInput);
    assert_eq!(error.io_kind(), None);
    fs::remove_file(&source).unwrap();
    let error = assert_kind(apply(&saved), ErrorKind::ChangedInput);
    assert_eq!(error.io_kind(), Some(io::ErrorKind::NotFound));
    let error = assert_kind(
        saved.save(&ws.root.join("plan.json")),
        ErrorKind::ChangedInput,
    );
    assert_eq!(error.io_kind(), Some(io::ErrorKind::NotFound));
    fs::write(&source, original).unwrap();
    apply(&saved).unwrap();
}

#[test]
fn unsupported_edits_and_missing_consent() {
    let ws = Workspace::new("win-x64");
    let rename = "[rename]\nmode = 'suffix'\nsuffix = '-vendor'";
    ws.plan("win-x64", "a.dll", rename).unwrap();
    // A certificate table. Its content is not read.
    ws.add_directory("a.dll", 4, &[8, 0, 0, 0, 0, 2, 2, 0]);
    assert_kind(
        ws.plan("win-x64", "a.dll", rename),
        ErrorKind::ConsentRequired,
    );
    let ws = Workspace::new("win-x64");
    // A bound import table.
    ws.add_directory("a.dll", 11, &[0; 8]);
    assert_kind(
        ws.plan("win-x64", "a.dll", rename),
        ErrorKind::UnsupportedEdit,
    );
}

#[test]
fn plans_that_do_not_hold_together() {
    let ws = Workspace::new("linux-x64");
    let saved = ws.plan("linux-x64", "liba.so", "").unwrap();
    let kind = ErrorKind::InvalidPlan;
    assert_kind(Plan::from_json("{}"), kind);
    let outdated = saved.to_json().unwrap().replace(
        &format!("\"policy_version\": {}", saved.policy_version),
        "\"policy_version\": 1",
    );
    assert_kind(Plan::from_json(&outdated), kind);
    let mut invalid = saved.clone();
    invalid.config.layout.library_dir = "../lib".into();
    assert_kind(invalid.to_json(), kind);
    assert_kind(apply(&invalid), kind);
    let mut empty = saved.clone();
    empty.files.clear();
    assert_kind(apply(&empty), kind);
    let mut wrong = saved.clone();
    wrong.files[0].imports.clear();
    assert_kind(apply(&wrong), kind);
    let mut edit = saved.clone();
    edit.files[0].edits.self_identity = Some(String::new());
    assert_kind(apply(&edit), ErrorKind::UnsupportedEdit);
    // Only the check of the finished bundle notices the other layout.
    let mut layout = saved.clone();
    layout.config.layout.library_dir = "lib".into();
    layout.config.layout.plugin_dir = "lib".into();
    assert_kind(apply(&layout), ErrorKind::VerificationFailed);
    assert!(!saved.output_root.exists());
}

#[test]
fn an_error_stays_small_enough_to_return_by_value() {
    // Clippy warns about error types from 128 bytes, also in code that wraps this one.
    assert!(size_of::<Error>() <= 32, "{} bytes", size_of::<Error>());
}

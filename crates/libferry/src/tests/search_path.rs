//! `omit_executable_search_path`: programs without a RUNPATH or LC_RPATH.

use crate::backend::{BinaryMetadata, EditingBackend, LiefBackend, SignatureState};
use crate::config::{ConfigPatch, Extra, ExtraKind, MachoIdentityStyle, Preset, Seed};
use crate::model::{BinaryFormat, CheckReport, FileRole};
use crate::sign::{AppleSigner, SigningBackend};
use crate::{Config, Plan, Target, apply, check, plan};
use lief::{
    elf::{
        self,
        dynamic::{Rpath, RunPath, Tag},
    },
    macho::{
        self,
        commands::{Commands, LoadCommandTypes, RPath},
    },
};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};
use tempfile::TempDir;

const UNIX_TARGETS: [Target; 4] = [
    Target::LinuxX64,
    Target::LinuxArm64,
    Target::OsxX64,
    Target::OsxArm64,
];

/// The search path that an input program already has.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Existing {
    Absent,
    Rpath,
    Runpath,
    /// One RUNPATH with two folders, or two LC_RPATH commands.
    Several,
}

struct Workspace {
    _temp: TempDir,
    root: PathBuf,
    config: Config,
}

impl Workspace {
    /// Programs and libraries go in separate folders, except on Windows.
    fn new(target: Target, fixtures: &str) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let input = root.join("input");
        fs::create_dir(&input).unwrap();
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/binaries")
            .join(fixtures);
        for entry in fs::read_dir(fixtures).unwrap() {
            let entry = entry.unwrap();
            fs::copy(entry.path(), input.join(entry.file_name())).unwrap();
        }
        let (preset, program) = match target.format() {
            BinaryFormat::Elf => ("appdir", "fixture"),
            BinaryFormat::MachO => ("macos-app", "fixture"),
            BinaryFormat::Pe => ("flat", "fixture.exe"),
        };
        let config = Config::merge(
            &Preset::builtin(preset).unwrap().unwrap(),
            None,
            ConfigPatch {
                target: Some(target),
                output: Some(root.join("bundle")),
                seeds: Some(vec![Seed {
                    path: input.join(program),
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

    fn for_target(target: Target) -> Self {
        Self::new(target, &target.to_string())
    }

    fn omit(mut self) -> Self {
        self.config.omit_executable_search_path = true;
        self
    }

    fn program(&self) -> PathBuf {
        self.config.seeds[0].path.clone()
    }

    fn build(&self) -> Plan {
        let plan = plan(&self.config).unwrap();
        // Only the saved form of the plan may matter.
        let plan = Plan::from_json(&plan.to_json().unwrap()).unwrap();
        apply(&plan).unwrap();
        plan
    }

    /// Inspect the bundle members with one role.
    fn built(&self, plan: &Plan, role: FileRole) -> Vec<BinaryMetadata> {
        plan.files
            .iter()
            .filter(|file| file.role == role)
            .map(|file| {
                LiefBackend
                    .inspect(&self.config.output.join(&file.destination), plan.target)
                    .unwrap()
            })
            .collect()
    }

    fn check(&self, omit: bool) -> CheckReport {
        let mut config = self.config.clone();
        config.seeds.clear();
        config.search_roots.clear();
        config.omit_executable_search_path = omit;
        check(&config).unwrap()
    }

    /// Start the bundled program, optionally with a caller-supplied library folder.
    fn run(&self, plan: &Plan, library_dir: bool) -> Output {
        let program = plan
            .files
            .iter()
            .find(|file| file.role == FileRole::Executable)
            .unwrap();
        let mut command = Command::new(self.config.output.join(&program.destination));
        command.current_dir(&self.root).env_clear();
        if library_dir {
            let variable = match plan.target.format() {
                BinaryFormat::MachO => "DYLD_LIBRARY_PATH",
                _ => "LD_LIBRARY_PATH",
            };
            command.env(
                variable,
                self.config.output.join(&self.config.layout.library_dir),
            );
        }
        command.output().unwrap()
    }
}

fn set_path(path: &Path, target: Target, existing: Existing) {
    const PATH: &str = "/build-only/lib";
    const OTHER: &str = "/build-only/other";
    if target.format() == BinaryFormat::Elf {
        let mut binary = elf::Binary::parse(path).unwrap();
        binary.remove_dynamic_entries_by_tag(Tag::RPATH);
        binary.remove_dynamic_entries_by_tag(Tag::RUNPATH);
        match existing {
            Existing::Absent => {}
            Existing::Rpath => {
                binary.add_dynamic_entry(&Rpath::new(PATH));
            }
            Existing::Runpath => {
                binary.add_dynamic_entry(&RunPath::new(PATH));
            }
            Existing::Several => {
                binary.add_dynamic_entry(&RunPath::new(&format!("{PATH}:{OTHER}")));
            }
        }
        binary.write(path);
    } else {
        let fat = macho::FatBinary::parse(path).unwrap();
        let mut binary = fat.iter().next().unwrap();
        binary.remove_commands_by_type(LoadCommandTypes::Rpath);
        if existing != Existing::Absent {
            binary.add_command(RPath::new(PATH)).unwrap();
        }
        if existing == Existing::Several {
            binary.add_command(RPath::new(OTHER)).unwrap();
        }
        binary.write(path);
    }
}

fn has_message(report: &CheckReport, text: &str) -> bool {
    report.findings.iter().any(|f| f.message.contains(text))
}

fn existing_paths(target: Target) -> &'static [Existing] {
    match target.format() {
        BinaryFormat::Elf => &[
            Existing::Absent,
            Existing::Rpath,
            Existing::Runpath,
            Existing::Several,
        ],
        _ => &[Existing::Absent, Existing::Rpath, Existing::Several],
    }
}

#[test]
fn programs_get_a_search_path_by_default_and_none_with_the_option() {
    for target in UNIX_TARGETS {
        let (program_path, library_path) = match target.format() {
            BinaryFormat::Elf => ("$ORIGIN/../lib", "$ORIGIN"),
            _ => ("@loader_path/../Frameworks", "@loader_path"),
        };
        let paths = |metadata: &BinaryMetadata| match target.format() {
            BinaryFormat::Elf => metadata.runpath.clone().unwrap_or_default(),
            _ => metadata.rpath.clone(),
        };
        for &existing in existing_paths(target) {
            for omit in [false, true] {
                let context = format!("{target} {existing:?} omit={omit}");
                let mut ws = Workspace::for_target(target);
                set_path(&ws.program(), target, existing);
                ws.config.omit_executable_search_path = omit;
                // A non-PIE program with 64 KB alignment and no room for a new
                // path. See the Linux limits.
                if target == Target::LinuxArm64 && existing == Existing::Absent && !omit {
                    let error = apply(&plan(&ws.config).unwrap()).unwrap_err();
                    assert!(error.diagnostic.message.contains("invalid PT_LOAD layout"));
                    assert!(!ws.config.output.exists());
                    continue;
                }
                let plan = ws.build();
                assert_eq!(plan.config.omit_executable_search_path, omit, "{context}");
                assert!(plan.warnings.iter().all(|w| !w.message.contains("omit_")));

                let programs = ws.built(&plan, FileRole::Executable);
                assert_eq!(programs.len(), 1, "{context}");
                let expected: &[&str] = if omit { &[] } else { &[program_path] };
                assert_eq!(paths(&programs[0]), expected, "{context}");
                if omit {
                    assert_eq!(programs[0].runpath, None, "{context}");
                    assert!(programs[0].rpath.is_empty(), "{context}");
                }
                let libraries = ws.built(&plan, FileRole::Library);
                assert_eq!(libraries.len(), 3, "{context}");
                for library in &libraries {
                    assert_eq!(paths(library), [library_path], "{context}");
                }
                if target.format() == BinaryFormat::MachO {
                    assert_eq!(programs[0].signature, SignatureState::Valid, "{context}");
                }

                assert!(ws.check(omit).success(), "{context}: {:?}", ws.check(omit));
                let other = ws.check(!omit);
                assert!(!other.success(), "{context}");
                let message = match (omit, target.format()) {
                    (false, _) => "executable has a library search path",
                    (true, BinaryFormat::Elf) => "requires origin-relative RUNPATH",
                    (true, _) => "requires relative LC_RPATH",
                };
                assert!(has_message(&other, message), "{context}: {other:?}");
            }
        }
    }
}

#[test]
fn the_plan_records_the_removal_and_leaves_programs_without_a_path_alone() {
    for target in UNIX_TARGETS {
        for &existing in existing_paths(target) {
            let ws = Workspace::for_target(target).omit();
            set_path(&ws.program(), target, existing);
            let input = LiefBackend.inspect(&ws.program(), target).unwrap();
            let count = input.rpath.len() + input.runpath.map_or(0, |paths| paths.len());
            let expected = match existing {
                Existing::Absent => 0,
                Existing::Rpath | Existing::Runpath => 1,
                Existing::Several => 2,
            };
            assert_eq!(count, expected, "{target} {existing:?}");
            let plan = plan(&ws.config).unwrap();
            let program = plan
                .files
                .iter()
                .find(|file| file.role == FileRole::Executable)
                .unwrap();
            let expected = (existing != Existing::Absent).then(Vec::new);
            assert_eq!(program.edits.lookup_paths, expected, "{target}");
        }
    }
}

#[test]
fn duplicate_elf_search_path_entries_are_refused_not_removed() {
    for (tag, message) in [
        (Tag::RUNPATH, "multiple ELF RUNPATH entries"),
        (Tag::RPATH, "multiple ELF RPATH entries"),
    ] {
        let ws = Workspace::for_target(Target::LinuxX64).omit();
        let mut binary = elf::Binary::parse(ws.program()).unwrap();
        binary.remove_dynamic_entries_by_tag(Tag::RUNPATH);
        for path in ["/build-only/lib", "/build-only/other"] {
            if tag == Tag::RUNPATH {
                binary.add_dynamic_entry(&RunPath::new(path));
            } else {
                binary.add_dynamic_entry(&Rpath::new(path));
            }
        }
        binary.write(ws.program());
        let error = plan(&ws.config).unwrap_err();
        assert!(error.diagnostic.message.contains(message), "{error}");
    }
}

#[test]
fn fat_programs_lose_their_search_path_too() {
    let ws = Workspace::new(Target::OsxArm64, "osx-fat").omit();
    let plan = ws.build();
    assert!(ws.built(&plan, FileRole::Executable)[0].rpath.is_empty());
    assert!(ws.check(true).success());
}

#[test]
fn a_program_without_a_search_path_needs_its_caller_to_name_the_library_folder() {
    let target = if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        Target::LinuxX64
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        Target::LinuxArm64
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        Target::OsxX64
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        Target::OsxArm64
    } else {
        eprintln!("SKIP native load without a search path: requires Linux or macOS");
        return;
    };
    let ws = Workspace::for_target(target);
    let plan = ws.build();
    assert!(ws.run(&plan, false).status.success());

    // The libraries are where the default search path would find them.
    let ws = Workspace::for_target(target).omit();
    let plan = ws.build();
    let alone = ws.run(&plan, false);
    assert!(!alone.status.success());
    assert!(
        String::from_utf8_lossy(&alone.stderr).contains("liba."),
        "{alone:?}"
    );
    let supplied = ws.run(&plan, true);
    assert!(supplied.status.success(), "{supplied:?}");
    assert!(String::from_utf8_lossy(&supplied.stdout).contains("libferry fixture"));
}

#[test]
fn check_still_requires_the_libraries_of_a_program_without_a_search_path() {
    for (target, library) in [
        (Target::LinuxArm64, "liba.so"),
        (Target::OsxArm64, "liba.dylib"),
    ] {
        let ws = Workspace::for_target(target).omit();
        ws.build();
        let libraries = ws.config.output.join(&ws.config.layout.library_dir);
        // A library in another folder is not where the caller is told to look.
        let elsewhere = ws.config.output.join(&ws.config.layout.executable_dir);
        fs::rename(libraries.join(library), elsewhere.join(library)).unwrap();
        assert!(has_message(
            &ws.check(true),
            "required dependency missing from bundle"
        ));
    }
}

#[test]
fn the_option_does_not_relax_the_check_of_libraries() {
    for (target, direct, transitive, message) in [
        (
            Target::LinuxArm64,
            "liba.so",
            "libb.so.1",
            "requires origin-relative RUNPATH",
        ),
        (
            Target::OsxArm64,
            "liba.dylib",
            "libb.1.dylib",
            "requires relative LC_RPATH",
        ),
    ] {
        let ws = Workspace::for_target(target).omit();
        ws.build();
        let libraries = ws.config.output.join(&ws.config.layout.library_dir);
        let finding = |file: &str, dependency: &str, message: &str| {
            let report = ws.check(true);
            assert!(!report.success());
            assert!(
                report.findings.iter().any(|f| {
                    f.binary == Some(libraries.join(file))
                        && f.message.contains(message)
                        && f.dependency
                            .as_deref()
                            .is_some_and(|d| d.ends_with(dependency))
                }),
                "{target}: {report:?}"
            );
        };

        // Only the program's caller supplies a folder. Libraries need their path.
        let library = libraries.join(direct);
        let original = fs::read(&library).unwrap();
        set_path(&library, target, Existing::Absent);
        if target.format() == BinaryFormat::MachO {
            AppleSigner.sign_ad_hoc(&library).unwrap();
        }
        finding(direct, transitive, message);
        fs::write(&library, original).unwrap();
        assert!(ws.check(true).success());

        fs::remove_file(libraries.join(transitive)).unwrap();
        finding(
            direct,
            transitive,
            "required dependency missing from bundle",
        );
    }
}

#[test]
fn libraries_of_such_a_program_must_be_in_the_library_folder() {
    for (target, library) in [
        (Target::LinuxArm64, "liba.so"),
        (Target::OsxArm64, "liba.dylib"),
    ] {
        let mut ws = Workspace::for_target(target);
        ws.config.seeds.push(Seed {
            path: ws.root.join("input").join(library),
            role: None,
            destination: Some(format!("other/{library}")),
        });
        plan(&ws.config).unwrap();
        let ws = ws.omit();
        let error = plan(&ws.config).unwrap_err();
        assert!(error.diagnostic.message.contains("library_dir"), "{error}");
        assert_eq!(error.diagnostic.binary, Some(ws.program()));
    }
}

/// Rewrite the path by which a macOS program refers to liba, and sign it again.
fn refer_to_liba(program: &Path, reference: &str) {
    let fat = macho::FatBinary::parse(program).unwrap();
    let mut binary = fat.iter().next().unwrap();
    for command in binary.commands() {
        if let Commands::Dylib(mut dylib) = command
            && dylib.name().ends_with("/liba.dylib")
        {
            dylib.set_name(reference);
        }
    }
    binary.write(program);
    AppleSigner.sign_ad_hoc(program).unwrap();
}

const PARENT_REFERENCE: &str = "set macho_identity_style = \"rpath\"";

#[test]
fn macho_programs_may_not_refer_to_libraries_through_a_parent_folder() {
    let mut ws = Workspace::for_target(Target::OsxArm64);
    ws.config.layout.macho_identity_style = MachoIdentityStyle::LoaderRelative;
    let plan = ws.build();
    let program = &ws.built(&plan, FileRole::Executable)[0];
    let fixed = "@loader_path/../Frameworks/liba.dylib";
    assert!(program.imports.iter().any(|i| i.name == fixed));
    assert!(program.rpath.is_empty());
    assert!(ws.check(false).success());
    let report = ws.check(true);
    assert!(has_message(&report, PARENT_REFERENCE), "{report:?}");

    let mut ws = ws.omit();
    ws.config.output = ws.root.join("refused");
    let error = crate::plan(&ws.config).unwrap_err();
    assert!(
        error.diagnostic.message.contains(PARENT_REFERENCE),
        "{error}"
    );
    assert_eq!(error.diagnostic.binary, Some(ws.program()));
    assert_eq!(error.diagnostic.dependency.as_deref(), Some(fixed));
}

#[test]
fn check_finds_every_form_of_a_parent_folder_reference() {
    let ws = Workspace::for_target(Target::OsxArm64).omit();
    ws.build();
    let program = ws.config.output.join("Contents/MacOS/fixture");
    for reference in [
        "@loader_path/../Frameworks/liba.dylib",
        "@executable_path/../Frameworks/liba.dylib",
        "@loader_path/./../Frameworks/liba.dylib",
        "@loader_path/sub/../../Frameworks/liba.dylib",
        "@rpath/../Frameworks/liba.dylib",
        "../Frameworks/liba.dylib",
    ] {
        refer_to_liba(&program, reference);
        // Leaving the library to the system does not make the reference safe.
        for exclude in [vec![], vec!["liba.dylib".to_owned()]] {
            let mut config = ws.config.clone();
            config.policy.exclude = exclude;
            let report = check(&config).unwrap();
            assert!(
                has_message(&report, PARENT_REFERENCE),
                "{reference}: {report:?}"
            );
        }
    }
}

#[test]
fn plan_refuses_a_parent_folder_reference_to_an_excluded_library() {
    let mut ws = Workspace::for_target(Target::OsxArm64);
    refer_to_liba(&ws.program(), "@executable_path/../lib/liba.dylib");
    ws.config.policy.exclude = vec!["liba.dylib".into()];
    plan(&ws.config).unwrap();
    let ws = ws.omit();
    let error = plan(&ws.config).unwrap_err();
    assert!(
        error.diagnostic.message.contains(PARENT_REFERENCE),
        "{error}"
    );
}

#[test]
fn macho_references_that_stay_below_the_program_are_accepted() {
    let mut ws = Workspace::for_target(Target::OsxArm64).omit();
    ws.config.layout.macho_identity_style = MachoIdentityStyle::LoaderRelative;
    ws.config.layout.executable_dir = "Contents".into();
    // A library may still refer to its neighbors through a parent folder.
    ws.config.extras.push(Extra {
        source: ws.root.join("input/liba.dylib"),
        kind: ExtraKind::Plugin,
        destination: "Contents/PlugIns/liba.dylib".into(),
    });
    let plan = ws.build();
    let names = |role| {
        let metadata = ws.built(&plan, role).remove(0);
        metadata.imports.into_iter().map(|i| i.name)
    };
    assert!(names(FileRole::Executable).any(|n| n == "@loader_path/PlugIns/liba.dylib"));
    assert!(names(FileRole::Plugin).any(|n| n == "@loader_path/../Frameworks/libb.1.dylib"));
    assert!(check(&ws.config).unwrap().success());
}

#[test]
fn windows_programs_are_the_same_with_and_without_the_option() {
    for target in [Target::WinX64, Target::WinArm64] {
        let ws = Workspace::for_target(target);
        let default = plan(&ws.config).unwrap();
        let ws = ws.omit();
        let plan = ws.build();
        assert_eq!(plan.files, default.files);
        assert_eq!(plan.warnings, default.warnings);
        assert!(ws.check(true).success());
        assert!(ws.check(false).success());
    }
}

#[test]
fn apply_refuses_a_plan_that_keeps_a_search_path_against_the_option() {
    for (target, path) in [
        (Target::LinuxArm64, "$ORIGIN/../lib"),
        (Target::OsxArm64, "@loader_path/../Frameworks"),
    ] {
        let ws = Workspace::for_target(target).omit();
        let mut plan = plan(&ws.config).unwrap();
        for file in &mut plan.files {
            if file.role == FileRole::Executable {
                file.edits.lookup_paths = Some(vec![path.into()]);
            }
        }
        let error = apply(&plan).unwrap_err();
        assert!(
            error
                .diagnostic
                .message
                .contains("executable has a library search path"),
            "{error}"
        );
        assert!(!ws.config.output.exists());
    }
}

#[test]
fn only_plans_that_use_the_option_mention_it() {
    const FIELD: &str = "omit_executable_search_path";
    let ws = Workspace::for_target(Target::LinuxArm64);
    let json = plan(&ws.config).unwrap().to_json().unwrap();
    // Older versions refuse unknown fields, and their plans look like this one.
    assert!(!json.contains(FIELD));
    let saved = Plan::from_json(&json).unwrap();
    assert!(!saved.config.omit_executable_search_path);

    let ws = ws.omit();
    let json = plan(&ws.config).unwrap().to_json().unwrap();
    assert!(json.contains(&format!("\"{FIELD}\": true")));
}

#[test]
fn the_option_merges_from_the_file_and_the_command_line() {
    let base = std::env::temp_dir();
    let merge = |file: &str, cli: Option<bool>| {
        let file = ConfigPatch::from_toml(&format!("schema_version = 1\n{file}"), &base).unwrap();
        let cli = ConfigPatch {
            target: Some(Target::LinuxX64),
            output: Some("bundle".into()),
            omit_executable_search_path: cli,
            ..Default::default()
        };
        Config::merge(&Preset::flat().unwrap(), Some(file), cli, &base)
            .unwrap()
            .omit_executable_search_path
    };
    assert!(!merge("", None));
    assert!(merge("", Some(true)));
    assert!(merge("omit_executable_search_path = true", None));
    assert!(!merge("omit_executable_search_path = true", Some(false)));
}

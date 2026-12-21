use libferry::backend::LiefBackend;
use libferry::config::{ConfigPatch, Extra, ExtraKind, Preset, RenameMode, Seed};
use libferry::model::{FileKind, FileRole, SignatureState};
use libferry::{Config, EditingBackend, Target, apply, check, plan};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

fn fixture(target: Target) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/binaries")
        .join(target.to_string())
}

fn builtin(name: &str) -> Preset {
    Preset::builtin(name).unwrap().unwrap()
}

fn config(preset: &Preset, root: &Path, target: Target, seed: &str) -> Config {
    Config::merge(
        preset,
        None,
        ConfigPatch {
            target: Some(target),
            output: Some(root.join("bundle")),
            seeds: Some(vec![Seed {
                path: fixture(target).join(seed),
                role: None,
                destination: None,
            }]),
            search_roots: Some(vec![fixture(target)]),
            ..Default::default()
        },
        root,
    )
    .unwrap()
}

fn relocate(config: &mut Config) {
    let p = plan(config).unwrap();
    assert_eq!(
        p.to_json().unwrap(),
        plan(config).unwrap().to_json().unwrap()
    );
    apply(&p).unwrap();
    let moved = config.output.with_file_name("moved");
    fs::rename(&config.output, &moved).unwrap();
    config.output = moved;
    config.search_roots.clear();
    config.redist_roots.clear();
    assert!(check(config).unwrap().success());
}

#[test]
fn nuget_and_jni_literal_paths_for_every_rid() {
    for target in [
        Target::LinuxX64,
        Target::LinuxArm64,
        Target::OsxX64,
        Target::OsxArm64,
        Target::WinX64,
        Target::WinArm64,
    ] {
        let seed = match target {
            Target::LinuxX64 | Target::LinuxArm64 => "liba.so",
            Target::OsxX64 | Target::OsxArm64 => "liba.dylib",
            Target::WinX64 | Target::WinArm64 => "a.dll",
        };
        for name in ["nuget", "jni"] {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().canonicalize().unwrap();
            let mut config = config(&builtin(name), &root, target, seed);
            let dir = if name == "nuget" {
                format!("runtimes/{target}/native")
            } else {
                format!("natives/{target}")
            };
            assert_eq!(config.layout.library_dir, dir);
            assert_eq!(config.layout.executable_dir, dir);
            assert_eq!(config.layout.plugin_dir, dir);
            assert_eq!(config.layout.data_dir, dir);
            assert_eq!(
                config.rename.mode,
                if name == "jni" {
                    RenameMode::Hash
                } else {
                    RenameMode::None
                }
            );
            let p = plan(&config).unwrap();
            assert_eq!(p.files.len(), 3);
            for file in &p.files {
                assert!(file.destination.starts_with(&format!("{dir}/")));
                let leaf = file.destination.rsplit('/').next().unwrap();
                if file.source.ends_with(seed) {
                    assert_eq!(leaf, seed);
                } else if name == "jni" {
                    assert!(leaf.contains(&file.sha256[..16]), "{leaf}");
                } else {
                    assert_eq!(leaf, file.source.file_name().unwrap().to_str().unwrap());
                }
            }
            relocate(&mut config);
            assert!(config.output.join(&dir).join(seed).is_file());
        }
    }
}

#[test]
fn app_layouts_move_check_and_load_on_matching_host() {
    for (name, target, exe, library, lookup, data) in [
        (
            "appdir",
            Target::LinuxX64,
            "usr/bin/fixture",
            "usr/lib/liba.so",
            "$ORIGIN/../lib",
            "usr/share",
        ),
        (
            "appdir",
            Target::LinuxArm64,
            "usr/bin/fixture",
            "usr/lib/liba.so",
            "$ORIGIN/../lib",
            "usr/share",
        ),
        (
            "macos-app",
            Target::OsxX64,
            "Contents/MacOS/fixture",
            "Contents/Frameworks/liba.dylib",
            "@loader_path/../Frameworks",
            "Contents/Resources",
        ),
        (
            "macos-app",
            Target::OsxArm64,
            "Contents/MacOS/fixture",
            "Contents/Frameworks/liba.dylib",
            "@loader_path/../Frameworks",
            "Contents/Resources",
        ),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let mut config = config(&builtin(name), &root, target, "fixture");
        assert_eq!(config.layout.data_dir, data);
        assert_eq!(config.rename.mode, RenameMode::None);
        relocate(&mut config);
        let metadata = LiefBackend
            .inspect(&config.output.join(exe), target)
            .unwrap();
        assert!(config.output.join(library).is_file());
        if name == "appdir" {
            assert_eq!(metadata.runpath.unwrap(), [lookup]);
        } else {
            assert!(
                metadata.rpath.iter().any(|p| p == lookup)
                    || metadata.imports.iter().any(|i| i.name.starts_with(lookup))
            );
            assert_eq!(metadata.signature, SignatureState::Valid);
        }
        let matches_host = match target {
            Target::LinuxX64 => cfg!(all(target_os = "linux", target_arch = "x86_64")),
            Target::LinuxArm64 => cfg!(all(target_os = "linux", target_arch = "aarch64")),
            Target::OsxX64 => cfg!(all(target_os = "macos", target_arch = "x86_64")),
            Target::OsxArm64 => cfg!(all(target_os = "macos", target_arch = "aarch64")),
            _ => false,
        };
        if matches_host {
            let result = Command::new(config.output.join(exe))
                .current_dir(&root)
                .env_clear()
                .output()
                .unwrap();
            assert!(result.status.success(), "{result:?}");
            assert!(String::from_utf8_lossy(&result.stdout).contains("libferry fixture"));
        }
    }
}

#[test]
fn custom_preset_overrides_plugin_closure_and_data_copy() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let input = root.join("input");
    fs::create_dir(&input).unwrap();
    let target = Target::LinuxArm64;
    let preset = Preset::from_toml(
        r#"
schema_version = 1
[rename]
mode = "hash"
[targets.linux-arm64.layout]
library_dir = "package/libs"
executable_dir = "package/bin"
plugin_dir = "package/plugins"
data_dir = "package/share"
[targets.linux-arm64.policy]
ids = ["linux-gnu"]
"#,
    )
    .unwrap();
    let bytes = b"\x00\xfffixture data\n";
    fs::write(input.join("resource.db"), bytes).unwrap();
    let patch = ConfigPatch::from_toml(
        r#"
schema_version = 1
target = "linux-arm64"
output = "bundle"
[rename]
mode = "suffix"
suffix = "-file"
[layout]
library_dir = "package/native"
[[extras]]
source = "resource.db"
kind = "data"
destination = "package/share/nested/resource.db"
"#,
        &input,
    )
    .unwrap();
    let mut config = Config::merge(
        &preset,
        Some(patch),
        ConfigPatch {
            output: Some(root.join("bundle")),
            seeds: Some(vec![Seed {
                path: fixture(target).join("libc-fixture.so.1"),
                role: Some(FileRole::Library),
                destination: None,
            }]),
            search_roots: Some(vec![fixture(target)]),
            ..Default::default()
        },
        &root,
    )
    .unwrap();
    assert_eq!(config.rename.mode, RenameMode::Suffix);
    assert_eq!(config.layout.library_dir, "package/native");
    config.extras.push(Extra {
        source: fixture(target).join("liba.so"),
        kind: ExtraKind::Plugin,
        destination: "package/plugins/liba.so".into(),
    });
    let p = plan(&config).unwrap();
    assert_eq!(p.files.len(), 4);
    assert!(
        p.files.iter().any(
            |f| f.kind == FileKind::Data && f.destination == "package/share/nested/resource.db"
        )
    );
    assert!(
        p.files
            .iter()
            .any(|f| f.role == FileRole::Plugin && f.destination == "package/plugins/liba.so")
    );
    assert!(
        p.files
            .iter()
            .any(|f| f.destination == "package/native/libb-file.so.1")
    );
    relocate(&mut config);
    assert_eq!(
        fs::read(config.output.join("package/share/nested/resource.db")).unwrap(),
        bytes
    );
    fs::remove_dir_all(input).unwrap();
    assert!(
        check(&config).unwrap().success(),
        "check must not read original data"
    );
    let resource = config.output.join("package/share/nested/resource.db");
    fs::remove_file(&resource).unwrap();
    assert!(!check(&config).unwrap().success());
    fs::copy(fixture(target).join("liba.so"), &resource).unwrap();
    assert!(
        !check(&config).unwrap().success(),
        "native file is not a data extra"
    );
    fs::write(resource, bytes).unwrap();
    let plugin = config.output.join("package/plugins/liba.so");
    let plugin_bytes = fs::read(&plugin).unwrap();
    fs::remove_file(&plugin).unwrap();
    assert!(!check(&config).unwrap().success());
    fs::write(plugin, plugin_bytes).unwrap();
    fs::remove_file(config.output.join("package/native/libb-file.so.1")).unwrap();
    assert!(!check(&config).unwrap().success());
}

#[test]
fn extra_conflicts_stale_data_and_unsupported_layouts_are_rejected() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let mut config = config(
        &Preset::flat().unwrap(),
        &root,
        Target::LinuxArm64,
        "liba.so",
    );
    let input = root.join("data");
    fs::create_dir(&input).unwrap();
    let source = input.join("data.db");
    fs::write(&source, b"data").unwrap();
    for destination in ["liba.so", "liba.so/child", "../escape"] {
        config.extras = vec![Extra {
            source: source.clone(),
            kind: ExtraKind::Data,
            destination: destination.into(),
        }];
        assert!(plan(&config).is_err(), "{destination}");
    }
    config.extras[0].destination = "data/resource.db".into();
    config.extras[0].source = fixture(Target::OsxArm64).join("liba.dylib");
    assert!(plan(&config).is_err(), "native file is not a data extra");
    config.extras[0].source = source.clone();
    let p = plan(&config).unwrap();
    fs::write(&source, b"changed").unwrap();
    assert!(apply(&p).is_err());
    assert!(!config.output.exists());
    for (name, target) in [
        ("appdir", Target::OsxArm64),
        ("macos-app", Target::LinuxArm64),
        ("appdir", Target::WinArm64),
        ("macos-app", Target::WinArm64),
    ] {
        assert!(
            Config::merge(
                &builtin(name),
                None,
                ConfigPatch {
                    target: Some(target),
                    output: Some(root.join("other")),
                    ..Default::default()
                },
                &root
            )
            .is_err()
        );
    }
    let mut pe = self::config(&builtin("nuget"), &root, Target::WinX64, "a.dll");
    pe.seeds[0].destination = Some("other/a.dll".into());
    assert!(plan(&pe).is_err());
}

#[test]
fn appimage_policy_is_a_soft_overlay() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let config = config(&builtin("appdir"), &root, Target::LinuxArm64, "liba.so");
    assert!(config.policy.ids.iter().any(|id| id == "appimage-overlay"));
    assert!(
        config
            .policy
            .rules
            .iter()
            .any(|rule| rule.id == "appimage-overlay:libGL.so.1" && !rule.hard)
    );
}

#[test]
fn split_macho_loader_relative_plugin_and_explicit_data() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let input = root.join("input");
    fs::create_dir(&input).unwrap();
    fs::write(input.join("Info.plist"), b"<plist/>").unwrap();
    let target = Target::OsxArm64;
    let mut config = config(&builtin("macos-app"), &root, target, "libc-fixture.1.dylib");
    config.layout.macho_identity_style = libferry::config::MachoIdentityStyle::LoaderRelative;
    config.extras = vec![
        Extra {
            source: fixture(target).join("liba.dylib"),
            kind: ExtraKind::Plugin,
            destination: "Contents/PlugIns/liba.dylib".into(),
        },
        Extra {
            source: input.join("Info.plist"),
            kind: ExtraKind::Data,
            destination: "Contents/Info.plist".into(),
        },
    ];
    relocate(&mut config);
    let plugin = LiefBackend
        .inspect(&config.output.join("Contents/PlugIns/liba.dylib"), target)
        .unwrap();
    assert!(
        plugin
            .imports
            .iter()
            .any(|i| i.name == "@loader_path/../Frameworks/libb.1.dylib")
    );
    assert_eq!(
        plugin.self_identity.as_deref(),
        Some("@loader_path/liba.dylib")
    );
    assert_eq!(plugin.signature, SignatureState::Valid);
    assert_eq!(
        fs::read(config.output.join("Contents/Info.plist")).unwrap(),
        b"<plist/>"
    );
}

#[test]
fn appimage_overlay_and_override_apply_to_plan_and_check() {
    use libferry::model::DependencyResolution;
    use lief::elf;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let input = root.join("input");
    fs::create_dir(&input).unwrap();
    let seed = input.join("liba.so");
    fs::copy(fixture(Target::LinuxArm64).join("liba.so"), &seed).unwrap();
    // Synthetic import only for static tests: do not execute this variant.
    let mut binary = elf::Binary::parse(&seed).unwrap();
    binary.add_library("libGL.so.1");
    binary.write(&seed);
    let mut config = config(&builtin("appdir"), &root, Target::LinuxArm64, "liba.so");
    config.seeds[0].path = seed;
    let p = plan(&config).unwrap();
    assert!(p.files.iter().flat_map(|f| &f.imports).any(|i| i.name == "libGL.so.1" &&
        matches!(&i.resolution, DependencyResolution::System { rule } if rule == "appimage-overlay:libGL.so.1")));
    apply(&p).unwrap();
    assert!(check(&config).unwrap().success());
    config.policy.include.push("libGL.so.1".into());
    assert!(!check(&config).unwrap().success());
    config.output = root.join("with-inclusion");
    assert_eq!(
        plan(&config).unwrap_err().0.dependency.as_deref(),
        Some("libGL.so.1")
    );
}

#[test]
fn check_rejects_out_of_bundle_lookup_and_symlink_members() {
    use lief::elf::{
        self,
        dynamic::{RunPath, Tag},
    };
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let mut config = config(&builtin("appdir"), &root, Target::LinuxArm64, "fixture");
    relocate(&mut config);
    let executable = config.output.join("usr/bin/fixture");
    let original = fs::read(&executable).unwrap();
    let mut binary = elf::Binary::parse(&executable).unwrap();
    binary.remove_dynamic_entries_by_tag(Tag::RUNPATH);
    binary.add_dynamic_entry(&RunPath::new("$ORIGIN/../../../outside"));
    binary.write(&executable);
    assert!(!check(&config).unwrap().success());
    fs::write(executable, original).unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(fixture(Target::LinuxArm64), config.output.join("outside"))
            .unwrap();
        assert!(!check(&config).unwrap().success());
    }
}

#[test]
fn check_accepts_equivalent_lookup_paths_without_allowing_escapes() {
    use libferry::config::MachoIdentityStyle;
    use libferry::model::Edits;
    use libferry::{SigningBackend, sign::AppleSigner};
    for (target, token) in [
        (Target::OsxArm64, "@loader_path"),
        (Target::LinuxX64, "$ORIGIN"),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let mut config = config(&Preset::flat().unwrap(), &root, target, "fixture");
        config.layout.macho_identity_style = MachoIdentityStyle::Rpath;
        apply(&plan(&config).unwrap()).unwrap();
        let executable = config.output.join("fixture");
        let findings = |paths: &[&str]| {
            let edits = Edits {
                lookup_paths: Some(paths.iter().map(|p| p.replace("TOKEN", token)).collect()),
                ..Default::default()
            };
            LiefBackend.edit(&executable, target, &edits).unwrap();
            if target == Target::OsxArm64 {
                AppleSigner.sign_ad_hoc(&executable).unwrap();
            }
            let findings = check(&config).unwrap().findings;
            findings
                .into_iter()
                .map(|finding| finding.message)
                .collect::<Vec<_>>()
        };
        for paths in [
            &["TOKEN/"][..],
            &["TOKEN/missing/", "TOKEN/"],
            // Two-entry RUNPATH: the second directory need not exist.
            &["TOKEN", "TOKEN/runtimes/linux-x64/native"],
        ] {
            assert_eq!(findings(paths), [""; 0], "{target} {paths:?}");
        }
        for path in ["TOKEN/../", "TOKEN/a/../../"] {
            let findings = findings(&[path]);
            assert!(findings[0].contains("escapes bundle"), "{findings:?}");
        }
        for path in ["TOKEN//", "TOKEN//a", "TOKEN/./", "TOKEN/a//b"] {
            let findings = findings(&[path]);
            assert!(findings[0].contains("unsafe relative"), "{findings:?}");
        }
    }
}

#[test]
fn directory_data_extra_can_share_native_preset_directory() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let mut config = config(&builtin("nuget"), &root, Target::LinuxX64, "liba.so");
    let data = root.join("data");
    fs::create_dir(&data).unwrap();
    fs::write(data.join("resource.txt"), b"resource").unwrap();
    config.extras.push(Extra {
        source: data,
        kind: ExtraKind::Data,
        destination: config.layout.data_dir.clone(),
    });
    relocate(&mut config);
}

#[test]
fn exact_and_nested_data_extras_are_credited_to_their_destinations() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let mut config = config(&Preset::flat().unwrap(), &root, Target::LinuxX64, "liba.so");
    let data = root.join("data");
    let nested = root.join("nested");
    fs::create_dir(&data).unwrap();
    fs::create_dir(&nested).unwrap();
    fs::write(data.join("resource.txt"), b"resource").unwrap();
    fs::write(nested.join("nested.txt"), b"nested").unwrap();
    let extra_dir = root.join("explicit");
    fs::create_dir(&extra_dir).unwrap();
    let extra = extra_dir.join("extra.csv");
    fs::write(&extra, b"extra").unwrap();
    config.extras = vec![
        Extra {
            source: data,
            kind: ExtraKind::Data,
            destination: "share/app".into(),
        },
        Extra {
            source: nested,
            kind: ExtraKind::Data,
            destination: "share/app/nested".into(),
        },
        Extra {
            source: extra,
            kind: ExtraKind::Data,
            destination: "share/app/extra.csv".into(),
        },
    ];
    relocate(&mut config);
}

#[test]
fn plugin_extra_under_data_directory_is_checked_as_native() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let mut config = config(&Preset::flat().unwrap(), &root, Target::LinuxX64, "fixture");
    let data = root.join("data");
    fs::create_dir(&data).unwrap();
    fs::write(data.join("resource.txt"), b"resource").unwrap();
    config.extras = vec![
        Extra {
            source: data,
            kind: ExtraKind::Data,
            destination: "share/app".into(),
        },
        Extra {
            source: fixture(Target::LinuxX64).join("liba.so"),
            kind: ExtraKind::Plugin,
            destination: "share/app/plugins/liba.so".into(),
        },
    ];
    relocate(&mut config);
}

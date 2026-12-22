//! Warnings of `check` about unrenamed copies and repeated library versions.

use libferry::config::{ConfigPatch, Extra, ExtraKind, Preset, Rename, RenameMode, Seed};
use libferry::model::{BinaryFormat, Diagnostic, Severity};
use libferry::{Config, Target, apply, check, plan};
use std::{
    fs,
    path::{Path, PathBuf},
};
use tempfile::TempDir;

const COPY: &str = "unrenamed copy left beside ";
const VERSIONS: &str = "more than one version of a library: ";
const HASH: &str = "0123456789abcdef";

fn fixtures(target: Target) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/binaries")
        .join(target.to_string())
}

/// A valid bundle that holds one library, without dependencies, under each of
/// the given paths. The returned configuration does not know the seeds.
fn bundle(target: Target, names: &[&str]) -> (TempDir, Config) {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let library = fixtures(target).join(match target.format() {
        BinaryFormat::Elf => "libc-fixture.so.1",
        BinaryFormat::MachO => "libc-fixture.1.dylib",
        BinaryFormat::Pe => "c-dependency.dll",
    });
    let seeds = names.iter().enumerate().map(|(i, name)| {
        // One folder each, so that names differing only in case can coexist.
        let dir = root.join(format!("input-{i}"));
        fs::create_dir(&dir).unwrap();
        let path = dir.join(name.rsplit('/').next().unwrap());
        fs::copy(&library, &path).unwrap();
        Seed {
            path,
            role: None,
            destination: Some((*name).into()),
        }
    });
    let mut config = Config::merge(
        &Preset::flat().unwrap(),
        None,
        ConfigPatch {
            target: Some(target),
            output: Some(root.join("bundle")),
            seeds: Some(seeds.collect()),
            ..Default::default()
        },
        &root,
    )
    .unwrap();
    config.layout.plugin_dir = match target.format() {
        BinaryFormat::Pe => ".".into(),
        _ => "plugins".into(),
    };
    apply(&plan(&config).unwrap()).unwrap();
    config.seeds.clear();
    (temp, config)
}

fn suffix(text: &str) -> Rename {
    Rename {
        mode: RenameMode::Suffix,
        suffix: Some(text.into()),
        keep: Vec::new(),
    }
}

fn hash() -> Rename {
    Rename {
        mode: RenameMode::Hash,
        ..Default::default()
    }
}

/// Runs `check` twice and requires the same, successful report.
fn findings(config: &Config) -> Vec<Diagnostic> {
    let report = check(config).unwrap();
    assert!(report.success(), "{:?}", report.findings);
    assert_eq!(report, check(config).unwrap());
    for finding in &report.findings {
        assert_eq!(finding.severity, Severity::Warning);
        assert_eq!(finding.target, Some(config.target));
    }
    report.findings
}

/// The bundled file and the message of each finding.
fn warnings(config: &Config) -> Vec<(String, String)> {
    findings(config)
        .into_iter()
        .map(|finding| {
            let binary = finding.binary.unwrap();
            let file = binary.strip_prefix(&config.output).unwrap();
            let file = file.to_str().unwrap().replace('\\', "/");
            (file, finding.message)
        })
        .collect()
}

/// The files reported as unrenamed copies. No other warning is accepted.
fn copies(target: Target, names: &[&str], rename: &Rename) -> Vec<String> {
    let (_temp, mut config) = bundle(target, names);
    config.rename = rename.clone();
    warnings(&config)
        .into_iter()
        .map(|(file, message)| {
            assert!(message.starts_with(COPY), "{message}");
            file
        })
        .collect()
}

/// The versions listed in the only warning, if there is one.
fn versions(target: Target, names: &[&str], rename: &Rename) -> Option<String> {
    let (_temp, mut config) = bundle(target, names);
    config.rename = rename.clone();
    let mut found = warnings(&config);
    assert!(found.len() < 2, "{found:?}");
    let (file, message) = found.pop()?;
    let list = message.strip_prefix(VERSIONS).expect(&message);
    let list = list.split_once(';').unwrap().0;
    assert_eq!(list.split(", ").next(), Some(&*file));
    Some(list.into())
}

#[test]
fn unrenamed_copy_beside_a_renamed_library_is_a_warning() {
    for (target, old, new) in [
        (Target::LinuxX64, "libfoo.so.1", "libfoo-vendor.so.1"),
        (Target::LinuxArm64, "libfoo.so", "libfoo-vendor.so"),
        (
            Target::LinuxArm64,
            "libfoo-2.0.so.0.1",
            "libfoo-2.0-vendor.so.0.1",
        ),
        (
            Target::OsxX64,
            "libfoo.1.2.dylib",
            "libfoo-vendor.1.2.dylib",
        ),
        (Target::OsxArm64, "libfoo.dylib", "libfoo-vendor.dylib"),
        (Target::WinX64, "foo.dll", "foo-vendor.dll"),
        (Target::WinArm64, "Foo.DLL", "foo-Vendor.dll"),
    ] {
        let (_temp, mut config) = bundle(target, &[old, new, "other.so"]);
        assert_eq!(warnings(&config), [], "{target}: no rename setting");
        config.rename = suffix("-vendor");
        let found = warnings(&config);
        assert_eq!(found.len(), 1, "{target}: {found:?}");
        assert_eq!(found[0].0, old);
        assert!(
            found[0].1.starts_with(&format!("{COPY}{new};")),
            "{found:?}"
        );
        assert!(found[0].1.contains("remove it"), "{found:?}");
        // The suffix must be the one in use.
        config.rename = suffix("-other");
        assert_eq!(warnings(&config), [], "{target}: other suffix");
    }
}

#[test]
fn unrenamed_copy_is_found_in_hash_mode_by_the_form_of_the_name() {
    for (target, old, new) in [
        (Target::LinuxX64, "libfoo.so.1", "libfoo-HASH.so.1"),
        (Target::OsxArm64, "libfoo.1.dylib", "libfoo-HASH.1.dylib"),
        (Target::WinX64, "foo.dll", "foo-HASH.dll"),
    ] {
        let renamed = new.replace("HASH", HASH);
        assert_eq!(copies(target, &[old, &renamed], &hash()), [old]);
        // Without hash mode, such a name means nothing.
        for rename in [Rename::default(), suffix("-vendor")] {
            assert!(copies(target, &[old, &renamed], &rename).is_empty());
        }
        for other in ["0123456789abcde", "0123456789abcdefa", "0123456789abcdeg"] {
            let other = new.replace("HASH", other);
            assert!(
                copies(target, &[old, &other], &hash()).is_empty(),
                "{other}"
            );
        }
    }
    // Hashes are written in lower case, and Linux names respect case.
    let upper = "libfoo-0123456789ABCDEF.so.1";
    assert!(copies(Target::LinuxX64, &["libfoo.so.1", upper], &hash()).is_empty());
}

#[test]
fn one_warning_names_every_renamed_counterpart() {
    let other = "libfoo-fedcba9876543210.so.1";
    let first = format!("libfoo-{HASH}.so.1");
    let (_temp, mut config) = bundle(Target::LinuxX64, &["libfoo.so.1", other, &first]);
    config.rename = hash();
    let found = warnings(&config);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].1.contains(&format!("{first}, {other};")),
        "{found:?}"
    );
}

#[test]
fn legitimately_unrenamed_files_are_not_reported() {
    let names = ["libfoo.so.1", "libfoo-vendor.so.1"];
    let mut keep = suffix("-vendor");
    keep.keep = vec!["libfoo.so.*".into()];
    assert!(copies(Target::LinuxX64, &names, &keep).is_empty());
    keep.keep = vec!["libbar.so.*".into()];
    assert_eq!(copies(Target::LinuxX64, &names, &keep), ["libfoo.so.1"]);
    // Windows patterns ignore case.
    keep.keep = vec!["FOO.*".into()];
    assert!(copies(Target::WinX64, &["foo.dll", "foo-vendor.dll"], &keep).is_empty());
    // libferry never renames the Visual C++ runtime.
    let names = ["msvcp140.dll", "msvcp140-vendor.dll"];
    assert!(copies(Target::WinX64, &names, &suffix("-vendor")).is_empty());

    // A counterpart in another folder, or of another version, is no evidence.
    let names = ["libfoo.so.1", "plugins/libfoo-vendor.so.1"];
    assert!(copies(Target::LinuxX64, &names, &suffix("-vendor")).is_empty());
    let names = ["libfoo.so.1.1", "libfoo-vendor.so.1", "libfoo2.so.1"];
    assert!(copies(Target::LinuxX64, &names, &suffix("-vendor")).is_empty());
    // The planner would not write the suffix behind the version.
    let names = ["libfoo.1.dylib", "libfoo.1-vendor.dylib"];
    assert!(copies(Target::OsxArm64, &names, &suffix("-vendor")).is_empty());
}

#[test]
fn configured_seeds_and_plugins_are_not_reported() {
    let names = ["libfoo.so.1", "libfoo-vendor.so.1"];
    let (_temp, mut config) = bundle(Target::LinuxX64, &names);
    config.rename = suffix("-vendor");
    let seed = |path: &str, destination: Option<&str>| Seed {
        path: config.output.join("..").join(path),
        role: None,
        destination: destination.map(Into::into),
    };
    let seeds = [
        (seed("sdk/libfoo.so.1", None), 0),
        (seed("sdk/build.so", Some("libfoo.so.1")), 0),
        (seed("sdk/libbar.so.1", None), 1),
        (seed("sdk/libfoo.so.1", Some("libbar.so.1")), 1),
    ];
    for (seed, expected) in seeds {
        config.seeds = vec![seed];
        assert_eq!(warnings(&config).len(), expected, "{:?}", config.seeds);
    }
    config.seeds.clear();
    config.extras = vec![Extra {
        source: config.output.join("unused"),
        kind: ExtraKind::Plugin,
        destination: "libfoo.so.1".into(),
    }];
    assert_eq!(warnings(&config), []);
}

#[test]
fn signed_windows_library_is_not_reported() {
    let (_temp, mut config) = bundle(Target::WinX64, &["foo.dll", "foo-vendor.dll"]);
    config.rename = suffix("-vendor");
    assert_eq!(warnings(&config).len(), 1);
    // Add a certificate table. Its content is not read.
    let path = config.output.join("foo.dll");
    let mut bytes = fs::read(&path).unwrap();
    bytes.resize(bytes.len().next_multiple_of(8), 0);
    let end = bytes.len() as u32;
    bytes.extend([8, 0, 0, 0, 0, 2, 2, 0]);
    let header = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
    let directory = header + 24 + 112 + 4 * 8;
    bytes[directory..directory + 4].copy_from_slice(&end.to_le_bytes());
    bytes[directory + 4..directory + 8].copy_from_slice(&8u32.to_le_bytes());
    fs::write(&path, bytes).unwrap();
    assert_eq!(warnings(&config), []);
}

#[test]
fn programs_are_not_reported() {
    let (_temp, mut config) = bundle(Target::LinuxX64, &["fixture-vendor"]);
    config.rename = suffix("-vendor");
    let input = fixtures(Target::LinuxX64);
    let output = config.output.clone();
    let mut program = config.clone();
    program.output = output.with_file_name("program");
    program.search_roots = vec![input.clone()];
    program.seeds = vec![Seed {
        path: input.join("fixture"),
        role: None,
        destination: None,
    }];
    apply(&plan(&program).unwrap()).unwrap();
    for entry in fs::read_dir(&program.output).unwrap() {
        let entry = entry.unwrap();
        fs::copy(entry.path(), output.join(entry.file_name())).unwrap();
    }
    assert!(output.join("fixture").is_file());
    assert_eq!(warnings(&config), []);
}

#[test]
fn source_library_left_in_a_planned_bundle_is_a_warning() {
    for (target, seed, old) in [
        (Target::LinuxX64, "liba.so", "libb.so.1"),
        (Target::LinuxArm64, "liba.so", "libb.so.1"),
        (Target::OsxX64, "liba.dylib", "libb.1.dylib"),
        (Target::OsxArm64, "liba.dylib", "libb.1.dylib"),
        (Target::WinX64, "a.dll", "b-dependency.dll"),
        (Target::WinArm64, "a.dll", "b-dependency.dll"),
    ] {
        let input = fixtures(target);
        for rename in [Rename::default(), suffix("-vendor"), hash()] {
            // The unrenamed bundle of the same input provides the old copies.
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().canonicalize().unwrap();
            let mut config = Config::merge(
                &Preset::flat().unwrap(),
                None,
                ConfigPatch {
                    target: Some(target),
                    output: Some(root.join("old")),
                    search_roots: Some(vec![input.clone()]),
                    seeds: Some(vec![Seed {
                        path: input.join(seed),
                        role: None,
                        destination: None,
                    }]),
                    ..Default::default()
                },
                &root,
            )
            .unwrap();
            apply(&plan(&config).unwrap()).unwrap();
            config.output = root.join("new");
            config.rename = rename.clone();
            let planned = plan(&config).unwrap();
            assert_eq!(planned.warnings, []);
            apply(&planned).unwrap();
            config.seeds.clear();
            assert_eq!(warnings(&config), []);
            for entry in fs::read_dir(root.join("old")).unwrap() {
                let entry = entry.unwrap();
                let copy = config.output.join(entry.file_name());
                if !copy.exists() {
                    fs::copy(entry.path(), copy).unwrap();
                }
            }
            let found = warnings(&config);
            let renames = rename.mode != RenameMode::None;
            assert_eq!(found.len(), if renames { 2 } else { 0 }, "{found:?}");
            assert_eq!(found.iter().any(|(file, _)| file == old), renames);
        }
    }
}

#[test]
fn two_versions_of_one_library_are_a_warning() {
    let none = Rename::default();
    for (names, expected) in [
        (
            vec!["libfoo.so.2", "libfoo.so.1"],
            "libfoo.so.1, libfoo.so.2",
        ),
        (
            vec!["libfoo.so.3.0.0", "libfoo.so.3.2.0"],
            "libfoo.so.3.0.0, libfoo.so.3.2.0",
        ),
        (
            vec!["libfoo.so.1.2", "libfoo.so.2"],
            "libfoo.so.1.2, libfoo.so.2",
        ),
        // Only the files that disagree are listed.
        (
            vec!["libfoo.so", "libfoo.so.1", "libfoo.so.1.1", "libfoo.so.1.2"],
            "libfoo.so.1.1, libfoo.so.1.2",
        ),
        (
            vec!["libfoo.so.1", "plugins/libfoo.so.2"],
            "libfoo.so.1, plugins/libfoo.so.2",
        ),
    ] {
        for target in [Target::LinuxX64, Target::LinuxArm64] {
            assert_eq!(versions(target, &names, &none).as_deref(), Some(expected));
        }
    }
    for (names, expected) in [
        (
            ["libfoo.1.dylib", "libfoo.2.dylib"],
            "libfoo.1.dylib, libfoo.2.dylib",
        ),
        (
            ["libfoo.1.2.dylib", "libFoo.1.3.dylib"],
            "libfoo.1.2.dylib, libFoo.1.3.dylib",
        ),
    ] {
        for target in [Target::OsxX64, Target::OsxArm64] {
            assert_eq!(versions(target, &names, &none).as_deref(), Some(expected));
        }
    }
}

#[test]
fn versions_are_compared_by_the_names_before_renaming() {
    let hashed = [
        format!("libfoo-{HASH}.so.1"),
        "libfoo-fedcba9876543210.so.2".into(),
    ];
    let hashed = hashed.each_ref().map(String::as_str);
    let vendor = ["libfoo-vendor.so.2", "libfoo.so.1"];
    for (names, rename) in [(hashed, hash()), (vendor, suffix("-vendor"))] {
        let expected = names.join(", ");
        assert_eq!(versions(Target::LinuxX64, &names, &rename), Some(expected));
        assert_eq!(versions(Target::LinuxX64, &names, &Rename::default()), None);
    }
    let both = ["libfoo-vendor.so.1", "libfoo-vendor.so.2"];
    let expected = Some(both.join(", "));
    assert_eq!(
        versions(Target::LinuxX64, &both, &Rename::default()),
        expected
    );
}

#[test]
fn aliases_and_other_libraries_are_not_two_versions() {
    let linux: [&[&str]; 7] = [
        &["libfoo.so", "libfoo.so.1", "libfoo.so.1.2.3"],
        &["libfoo2.so.1", "libfoo3.so.2", "libfoo.so.3"],
        &["libfoo-3.3.so", "libfoo-3.2.so"],
        &["libhdf5.so.320", "libhdf5_hl.so.310", "libhdf.so.10"],
        &["libFoo.so.1", "libfoo.so.2"],
        &["libfoo.so.1", "libfoo.so.beta"],
        &["libfoo.so.1", "libfoo.so..2"],
    ];
    for names in linux {
        let found = versions(Target::LinuxX64, names, &Rename::default());
        assert_eq!(found, None, "{names:?}");
    }
    let macos: [&[&str]; 3] = [
        &["libfoo.dylib", "libfoo.39.dylib", "libfoo.39.3.13.dylib"],
        &["libfoo2.1.dylib", "libfoo3.2.dylib", "libfoo_hl.3.dylib"],
        &["libfoo-3_4.33.dylib", "libbar-3_4.32.dylib"],
    ];
    for names in macos {
        let found = versions(Target::OsxArm64, names, &Rename::default());
        assert_eq!(found, None, "{names:?}");
    }
    // Windows names have no fixed place for a version.
    let windows: [&[&str]; 3] = [
        &["msvcp140_1.dll", "msvcp140_2.dll"],
        &["foo-1.dll", "foo-2.dll"],
        &["foo.1.dll", "foo.2.dll"],
    ];
    for names in windows {
        let found = versions(Target::WinX64, names, &Rename::default());
        assert_eq!(found, None, "{names:?}");
    }
}

#[test]
fn plan_records_two_versions_with_their_source() {
    for (target, names) in [
        (Target::LinuxArm64, ["libfoo.so.1", "libfoo.so.2"]),
        (Target::OsxX64, ["libfoo.1.dylib", "libfoo.2.dylib"]),
        (Target::WinX64, ["foo-1.dll", "foo-2.dll"]),
    ] {
        let (temp, mut config) = bundle(target, &names);
        let root = temp.path().canonicalize().unwrap();
        config.output = root.join("again");
        config.seeds = (0..2)
            .map(|i| Seed {
                path: root.join(format!("input-{i}")).join(names[i]),
                role: None,
                destination: None,
            })
            .collect();
        let planned = plan(&config).unwrap();
        if target.format() == BinaryFormat::Pe {
            assert_eq!(planned.warnings, []);
            continue;
        }
        let [warning] = &planned.warnings[..] else {
            panic!("{:?}", planned.warnings);
        };
        assert_eq!(warning.severity, Severity::Warning);
        assert_eq!(warning.binary.as_ref(), Some(&config.seeds[0].path));
        assert!(warning.message.starts_with(VERSIONS), "{warning:?}");
        assert!(warning.message.contains(&names.join(", ")), "{warning:?}");
        // The file decisions are the same as without the warning.
        config.seeds.pop();
        assert_eq!(planned.files[0], plan(&config).unwrap().files[0]);
    }
}

#[test]
fn suffix_that_ends_like_a_version_is_recognized() {
    for text in ["-3.13", "-v1.2", "-1"] {
        let rename = suffix(text);
        for (target, old, new, other) in [
            (
                Target::LinuxX64,
                "libfoo.so.1",
                "libfoo@.so.1",
                "libfoo@.so.2",
            ),
            (
                Target::OsxArm64,
                "libfoo.1.dylib",
                "libfoo@.1.dylib",
                "libfoo@.2.dylib",
            ),
            (Target::OsxX64, "libfoo.dylib", "libfoo@.dylib", ""),
            (Target::WinX64, "foo.dll", "foo@.dll", ""),
        ] {
            let new = new.replace('@', text);
            assert_eq!(copies(target, &[old, &new], &rename), [old], "{new}");
            if !other.is_empty() {
                let other = other.replace('@', text);
                let expected = format!("{other}, {old}");
                assert_eq!(versions(target, &[old, &other], &rename), Some(expected));
            }
        }
    }
}

#[test]
fn suffix_inside_the_name_of_a_library_is_not_removed() {
    let vendor = suffix("-vendor");
    for (old, new) in [
        ("libfoo-vendor.so.1", "libfoo-vendor-vendor.so.1"),
        ("libfoo-vendor-core.so.1", "libfoo-vendor-core-vendor.so.1"),
    ] {
        assert_eq!(copies(Target::LinuxX64, &[old, new], &vendor), [old]);
    }
    let names = ["libfoo-core-vendor.so.1", "libfoo-vendor-core-vendor.so.1"];
    assert!(copies(Target::LinuxX64, &names, &vendor).is_empty());
    // The two places where this suffix fits overlap. Only the second is right.
    let names = ["libfoo-1.dylib", "libfoo-1-1-.dylib"];
    assert_eq!(copies(Target::OsxX64, &names, &suffix("-1-")), [names[0]]);
}

#[test]
fn hash_made_of_digits_is_not_a_version() {
    let rename = hash();
    let digits = "0123456789012345";
    for (target, old, new) in [
        (Target::LinuxX64, "libfoo.so.1.2", "libfoo-@.so.1.2"),
        (Target::OsxX64, "libfoo.1.2.dylib", "libfoo-@.1.2.dylib"),
        (Target::OsxArm64, "libfoo-3.3.dylib", "libfoo-3-@.3.dylib"),
        (Target::WinX64, "foo-1.dll", "foo-1-@.dll"),
    ] {
        let new = new.replace('@', digits);
        assert_eq!(copies(target, &[old, &new], &rename), [old]);
    }
    let names = [format!("libfoo-{digits}.2.dylib"), "libfoo.1.dylib".into()];
    let names = names.each_ref().map(String::as_str);
    let found = versions(Target::OsxX64, &names, &rename);
    assert_eq!(found, Some(names.join(", ")));
}

#[test]
fn suffix_case_follows_the_target() {
    let rename = suffix("-MaxVer");
    for (target, old, new) in [
        (Target::OsxArm64, "libfoo.1.dylib", "libfoo-MaxVer.1.dylib"),
        (Target::OsxX64, "libfoo.1.dylib", "libFoo-maxver.1.dylib"),
        (Target::WinX64, "foo.dll", "foo-MaxVer.dll"),
        (Target::WinArm64, "Foo.dll", "foo-MAXVER.DLL"),
        (Target::LinuxX64, "libfoo.so.1", "libfoo-MaxVer.so.1"),
    ] {
        assert_eq!(copies(target, &[old, new], &rename), [old], "{target}");
    }
    let names = ["libfoo-MaxVer.2.dylib", "libfoo.1.dylib"];
    let found = versions(Target::OsxArm64, &names, &rename);
    assert_eq!(found, Some(names.join(", ")));
    let names = ["libfoo.so.1", "libfoo-maxver.so.1"];
    assert!(copies(Target::LinuxX64, &names, &rename).is_empty());
}

#[test]
fn plan_compares_the_versions_of_plugins() {
    let names = ["libfoo.so.1", "libfoo.so.2"];
    let (temp, mut config) = bundle(Target::LinuxX64, &names);
    let root = temp.path().canonicalize().unwrap();
    config.output = root.join("again");
    config.extras = (0..2)
        .map(|i| Extra {
            source: root.join(format!("input-{i}")).join(names[i]),
            kind: ExtraKind::Plugin,
            destination: format!("plugins/{}", names[i]),
        })
        .collect();
    let planned = plan(&config).unwrap();
    assert_eq!(planned.warnings.len(), 1);
    let expected = "plugins/libfoo.so.1, plugins/libfoo.so.2;";
    assert!(planned.warnings[0].message.contains(expected));
    apply(&planned).unwrap();
    assert_eq!(warnings(&config).len(), 1);
}

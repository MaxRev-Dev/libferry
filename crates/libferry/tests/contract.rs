use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use libferry::config::{Config, ConfigPatch, Preset, RenameMode};
use libferry::model::{
    Abi, Architecture, BinaryFormat, CheckReport, DependencyResolution, Diagnostic, Edits, Error,
    FileKind, FileRole, ImportKind, ImportRename, Plan, PlannedFile, ResolvedImport, Severity,
    Target, TargetOs,
};

fn base() -> PathBuf {
    std::env::current_dir().unwrap().join("contract-input")
}

fn config_from(text: &str) -> Result<Config, libferry::Error> {
    let base = base();
    let file = ConfigPatch::from_toml(text, &base)?;
    Config::merge(&Preset::flat()?, Some(file), ConfigPatch::default(), &base)
}

#[test]
fn exactly_six_canonical_rids_with_explicit_os_arch_and_abi() {
    for (rid, os, arch, abi, format) in [
        (
            "linux-x64",
            TargetOs::Linux,
            Architecture::X64,
            Abi::Gnu,
            BinaryFormat::Elf,
        ),
        (
            "linux-arm64",
            TargetOs::Linux,
            Architecture::Arm64,
            Abi::Gnu,
            BinaryFormat::Elf,
        ),
        (
            "osx-x64",
            TargetOs::Macos,
            Architecture::X64,
            Abi::Darwin,
            BinaryFormat::MachO,
        ),
        (
            "osx-arm64",
            TargetOs::Macos,
            Architecture::Arm64,
            Abi::Darwin,
            BinaryFormat::MachO,
        ),
        (
            "win-x64",
            TargetOs::Windows,
            Architecture::X64,
            Abi::Windows,
            BinaryFormat::Pe,
        ),
        (
            "win-arm64",
            TargetOs::Windows,
            Architecture::Arm64,
            Abi::Windows,
            BinaryFormat::Pe,
        ),
    ] {
        let target: Target = rid.parse().unwrap();
        assert_eq!(target.to_string(), rid);
        assert_eq!(target.os(), os);
        assert_eq!(target.architecture(), arch);
        assert_eq!(target.abi(), abi);
        assert_eq!(target.format(), format);
    }
    for unsupported in ["linux-musl-x64", "win-arm64ec", "macos-arm64", "x86_64", ""] {
        assert!(unsupported.parse::<Target>().is_err(), "{unsupported}");
    }
}

#[test]
fn strict_config_schema_rejects_missing_version_and_unknown_fields() {
    let base = base();
    for invalid in [
        "target = 'linux-x64'",
        "schema_version = 2",
        "schema_version = 1\nunknown = true",
        "schema_version = 1\n[rename]\nunknown = true",
        "schema_version = 1\n[[seeds]]\npath = 'liba.so'\nunknown = true",
        "schema_version = 1\ntarget = 'win-x86'",
    ] {
        assert!(ConfigPatch::from_toml(invalid, &base).is_err(), "{invalid}");
    }
    assert!(Preset::from_toml("schema_version = 2\n[targets]").is_err());
    assert!(Preset::from_toml("schema_version = 1\nunknown = true\n[targets]").is_err());
}

#[test]
fn literal_flat_layout_and_default_policy_for_each_rid() {
    for (rid, policy) in [
        ("linux-x64", "linux-gnu"),
        ("linux-arm64", "linux-gnu"),
        ("osx-x64", "macos"),
        ("osx-arm64", "macos"),
        ("win-x64", "windows"),
        ("win-arm64", "windows"),
    ] {
        let config = config_from(&format!(
            "schema_version = 1\ntarget = '{rid}'\noutput = 'bundle'"
        ))
        .unwrap();
        assert_eq!(config.layout.library_dir, ".");
        assert_eq!(config.layout.executable_dir, ".");
        assert_eq!(config.layout.plugin_dir, ".");
        assert_eq!(config.layout.data_dir, ".");
        assert_eq!(config.rename.mode, RenameMode::None);
        assert_eq!(config.policy.ids, [policy]);
        assert_eq!(config.policy.glibc_floor, "2.35");
        assert!(!config.allow_pe_signature_loss);
    }
}

#[test]
fn windows_system_libraries_follow_the_target_architecture() {
    let rules = |rid: &str| {
        config_from(&format!(
            "schema_version = 1\ntarget = '{rid}'\noutput = 'bundle'"
        ))
        .unwrap()
        .policy
        .rules
        .into_iter()
        .map(|rule| (rule.id, rule.hard))
        .collect::<BTreeSet<_>>()
    };
    let (x64, arm64) = (rules("win-x64"), rules("win-arm64"));
    for (id, hard, on_x64, on_arm64) in [
        ("windows:kernel32.dll", true, true, true),
        ("windows:d3d11.dll", false, true, true),
        // Not in System32 of Arm64 Windows, so it must come from a search root.
        ("windows:difxapi.dll", true, true, false),
        ("windows:wmvcore.dll", false, true, false),
        ("windows:aadauthhelper.dll", false, false, true),
        // Windows components, although the Visual C++ name patterns match them.
        ("windows:mfc42.dll", false, true, true),
        ("windows:mfc42u.dll", false, true, true),
        ("windows:mfcaptureengine.dll", false, true, true),
        ("windows:mfcore.dll", false, true, true),
        ("windows:mfcsubs.dll", false, true, true),
        ("windows:msvcp110_win.dll", false, true, true),
        ("windows:msvcp60.dll", false, true, true),
    ] {
        assert_eq!(x64.contains(&(id.into(), hard)), on_x64, "win-x64 {id}");
        assert_eq!(
            arm64.contains(&(id.into(), hard)),
            on_arm64,
            "win-arm64 {id}"
        );
    }
    let hard = |rules: &BTreeSet<(String, bool)>| {
        rules
            .iter()
            .filter(|r| r.1)
            .cloned()
            .collect::<BTreeSet<_>>()
    };
    let mut expected = hard(&x64);
    expected.remove(&("windows:difxapi.dll".to_owned(), true));
    assert_eq!(hard(&arm64), expected);
}

#[test]
fn merge_replaces_lists_and_scalars_but_merges_table_fields() {
    let file_base = base().join("file");
    let cli_base = base().join("cli");
    let preset = Preset::from_toml(
        r#"
schema_version = 1
[rename]
mode = "hash"
keep = ["preset*"]
[targets.linux-arm64.layout]
library_dir = "lib"
executable_dir = "bin"
plugin_dir = "plugins"
data_dir = "share"
[targets.linux-arm64.policy]
ids = ["linux-gnu"]
exclude = ["preset.so"]
"#,
    )
    .unwrap();
    let file = ConfigPatch::from_toml(
        r#"
schema_version = 1
target = "linux-x64"
output = "file-out"
search_roots = ["z-root", "a-root"]
redist_roots = ["file-redist"]
[[seeds]]
path = "liba.so"
role = "library"
[rename]
mode = "suffix"
suffix = "-file"
keep = ["file*"]
[policy]
include = ["file.so"]
[layout]
data_dir = "file-share"
"#,
        &file_base,
    )
    .unwrap();
    let mut cli = ConfigPatch::from_toml(
        r#"
schema_version = 1
target = "linux-arm64"
output = "cli-out"
redist_roots = []
[rename]
suffix = "-cli"
keep = []
[layout]
plugin_dir = "cli-plugins"
"#,
        &cli_base,
    )
    .unwrap();
    // CLI can construct explicit patches without parsing a TOML document;
    // its relative paths still resolve against invocation cwd.
    cli.output = Some(PathBuf::from("cli-out"));
    let config = Config::merge(&preset, Some(file), cli, &cli_base).unwrap();
    assert_eq!(config.target, Target::LinuxArm64);
    assert_eq!(config.output, cli_base.join("cli-out"));
    assert_eq!(
        config.search_roots,
        [file_base.join("z-root"), file_base.join("a-root")]
    );
    assert!(config.redist_roots.is_empty());
    assert_eq!(config.seeds[0].path, file_base.join("liba.so"));
    assert_eq!(config.rename.mode, RenameMode::Suffix);
    assert_eq!(config.rename.suffix.as_deref(), Some("-cli"));
    assert!(config.rename.keep.is_empty());
    assert_eq!(config.policy.ids, ["linux-gnu"]);
    assert_eq!(config.policy.exclude, ["preset.so"]);
    assert_eq!(config.policy.include, ["file.so"]);
    assert_eq!(config.layout.library_dir, "lib");
    assert_eq!(config.layout.executable_dir, "bin");
    assert_eq!(config.layout.plugin_dir, "cli-plugins");
    assert_eq!(config.layout.data_dir, "file-share");
}

#[test]
fn maps_target_absolute_paths_without_host_fallback() {
    for rid in ["win-x64", "win-arm64"] {
        let config = config_from(&format!(
            r#"
schema_version = 1
target = "{rid}"
output = "bundle"
[[path_mappings]]
target_prefix = 'C:\SDK'
host_root = "sdk"
[[path_mappings]]
target_prefix = 'C:\SDK\lib'
host_root = "library"
"#
        ))
        .unwrap();
        assert_eq!(
            config.map_target_path(r"c:\sdk/LIB\A.dll").unwrap(),
            Some(base().join("library").join("A.dll"))
        );
        assert_eq!(config.map_target_path(r"C:\SDK-other\A.dll").unwrap(), None);
        assert!(config.map_target_path(r"C:\SDK\..\outside.dll").is_err());
        assert_eq!(config.map_target_path(r"C:\other\..\A.dll").unwrap(), None);
    }
}

#[test]
fn unmapped_build_paths_are_ignored_but_mapped_paths_remain_strict() {
    for rid in ["linux-x64", "osx-arm64"] {
        let config = config_from(&format!(
            "schema_version = 1\ntarget = '{rid}'\noutput = 'bundle'"
        ))
        .unwrap();
        for path in ["/other/../lib", "/other//lib"] {
            assert_eq!(config.map_target_path(path).unwrap(), None);
        }
        let config = config_from(&format!(
            "schema_version = 1\ntarget = '{rid}'\noutput = 'bundle'\n[[path_mappings]]\ntarget_prefix = '/sdk'\nhost_root = 'sdk'"
        )).unwrap();
        for path in ["/other/../lib", "/other//lib"] {
            assert_eq!(config.map_target_path(path).unwrap(), None);
        }
        for path in ["/sdk/../lib", "/sdk//lib"] {
            assert!(config.map_target_path(path).is_err(), "{path}");
        }
    }
}

#[test]
fn windows_target_mapping_is_case_insensitive_for_non_ascii_names() {
    for rid in ["win-x64", "win-arm64"] {
        let config = config_from(&format!(
            r#"
schema_version = 1
target = "{rid}"
output = "bundle"
[[path_mappings]]
target_prefix = 'C:\SDK\Über'
host_root = "sdk"
"#
        ))
        .unwrap();
        assert_eq!(
            config.map_target_path(r"c:\sdk\über\A.dll").unwrap(),
            Some(base().join("sdk").join("A.dll"))
        );
    }
}

#[test]
fn rejects_unsafe_destinations_and_non_flat_pe_layout() {
    for invalid in [
        "../escape",
        "/absolute",
        "C:/absolute",
        "a/../../escape",
        "a\\..\\escape",
        "",
    ] {
        let text = format!(
            "schema_version = 1\ntarget = 'linux-x64'\noutput = 'bundle'\n[[extras]]\nsource = 'data'\nkind = 'data'\ndestination = '{invalid}'"
        );
        assert!(config_from(&text).is_err(), "{invalid:?}");
    }
    for rid in ["win-x64", "win-arm64"] {
        let text = format!(
            "schema_version = 1\ntarget = '{rid}'\noutput = 'bundle'\n[layout]\nlibrary_dir = 'lib'"
        );
        assert!(config_from(&text).is_err(), "{rid}");
    }
}

#[test]
fn rejects_invalid_rename_suffix_and_conflicting_policy_overrides() {
    for section in [
        "[rename]\nmode = 'suffix'\nsuffix = '../unsafe'",
        "[rename]\nmode = 'suffix'",
        "[rename]\nmode = 'hash'\nsuffix = '-vendor'",
        "[rename]\nmode = 'none'\nsuffix = '-vendor'",
        "[policy]\ninclude = ['libfoo.so']\nexclude = ['libfoo.so']",
        "[policy]\nglibc_floor = 'invalid'",
    ] {
        let text =
            format!("schema_version = 1\ntarget = 'linux-x64'\noutput = 'bundle'\n{section}");
        assert!(config_from(&text).is_err(), "{section}");
    }
    // Windows names ignore case, so these name the same file.
    for (rid, conflict) in [("linux-x64", false), ("win-x64", true), ("win-arm64", true)] {
        let text = format!(
            "schema_version = 1\ntarget = '{rid}'\noutput = 'bundle'\n[policy]\ninclude = ['Foo.dll']\nexclude = ['foo.DLL']"
        );
        assert_eq!(config_from(&text).is_err(), conflict, "{rid}");
    }
}

fn planned_file(destination: &str) -> PlannedFile {
    PlannedFile {
        source: base().join(destination),
        sha256: "ab".repeat(32),
        destination: destination.into(),
        kind: FileKind::Native,
        role: FileRole::Library,
        imports: Vec::new(),
        edits: Edits::default(),
        sign: false,
        replaces_macho_signature: false,
    }
}

fn sample_plan() -> Plan {
    let config = config_from(
        "schema_version = 1\ntarget = 'linux-x64'\noutput = 'bundle'\nsearch_roots = ['z-root', 'a-root']"
    ).unwrap();
    let mut a = planned_file("a.so");
    a.imports = vec![
        ResolvedImport {
            name: "zz-original.so".into(),
            kind: ImportKind::Normal,
            resolution: DependencyResolution::Bundled {
                destination: "z.so".into(),
            },
        },
        ResolvedImport {
            name: "z-original.so".into(),
            kind: ImportKind::Normal,
            resolution: DependencyResolution::Bundled {
                destination: "z.so".into(),
            },
        },
        ResolvedImport {
            name: "libc.so.6".into(),
            kind: ImportKind::Normal,
            resolution: DependencyResolution::System {
                rule: "glibc".into(),
            },
        },
    ];
    a.edits.imports = vec![
        ImportRename {
            old_name: "zz-original.so".into(),
            new_name: "z.so".into(),
            kind: ImportKind::Normal,
        },
        ImportRename {
            old_name: "z-original.so".into(),
            new_name: "z.so".into(),
            kind: ImportKind::Normal,
        },
    ];
    a.edits.lookup_paths = Some(vec!["$ORIGIN/z".into(), "$ORIGIN/a".into()]);
    Plan::new(config, vec![planned_file("z.so"), a], Vec::new()).unwrap()
}

#[test]
fn plan_serialization_is_deterministic_preserving_ordered_searches() {
    let plan = sample_plan();
    let bytes = plan.to_json().unwrap();
    let mut reordered = plan.clone();
    reordered.files.reverse();
    reordered.files.iter_mut().for_each(|file| {
        file.imports.reverse();
        file.edits.imports.reverse();
    });
    assert_eq!(bytes, reordered.to_json().unwrap());
    let decoded = Plan::from_json(&bytes).unwrap();
    assert_eq!(decoded.files[0].destination, "a.so");
    assert_eq!(decoded.files[0].imports[0].name, "libc.so.6");
    assert_eq!(decoded.files[0].edits.imports[0].old_name, "z-original.so");
    assert_eq!(
        decoded.files[0].edits.lookup_paths.as_ref().unwrap(),
        &["$ORIGIN/z", "$ORIGIN/a"]
    );
    assert_eq!(
        decoded.config.search_roots,
        [base().join("z-root"), base().join("a-root")]
    );
    assert_eq!(decoded.to_json().unwrap(), bytes);
}

#[test]
fn saved_plan_rejects_unknown_fields_and_schema_versions() {
    let json = sample_plan().to_json().unwrap();
    for (pointer, field, value) in [
        ("", "schema_version", serde_json::json!(2)),
        ("", "unknown", serde_json::json!(true)),
        ("/config/layout", "unknown", serde_json::json!(true)),
        ("/files/0/edits", "unknown", serde_json::json!(true)),
        (
            "/files/0/imports/0/resolution",
            "unknown",
            serde_json::json!(true),
        ),
    ] {
        let mut plan: serde_json::Value = serde_json::from_str(&json).unwrap();
        plan.pointer_mut(pointer).unwrap()[field] = value;
        assert!(
            Plan::from_json(&plan.to_string()).is_err(),
            "{pointer}/{field}"
        );
    }
}

#[test]
fn saved_plan_rejects_malformed_file_paths_digests_and_collisions() {
    let json = sample_plan().to_json().unwrap();
    for (field, invalid) in [
        ("destination", "../outside"),
        ("destination", "C:/outside"),
        ("destination", "z.so"),
        ("source", "relative"),
        ("sha256", "not a digest"),
    ] {
        let mut plan: serde_json::Value = serde_json::from_str(&json).unwrap();
        plan["files"][0][field] = serde_json::json!(invalid);
        assert!(
            Plan::from_json(&plan.to_string()).is_err(),
            "{field}: {invalid}"
        );
    }
    let mut plan = sample_plan();
    plan.output_root = Path::new("relative").to_path_buf();
    assert!(plan.to_json().is_err());
}

#[test]
fn planned_file_cannot_also_be_a_destination_directory() {
    let mut plan = sample_plan();
    plan.files.push(planned_file("z.so/nested.so"));
    assert!(plan.to_json().is_err());
}

#[test]
fn structured_diagnostics_round_trip_and_findings_determine_success() {
    let warning = Diagnostic {
        severity: Severity::Warning,
        message: "optional dependency missing".into(),
        target: Some(Target::OsxArm64),
        binary: Some(base().join("liba.dylib")),
        dependency: Some("liboptional.dylib".into()),
        attempted_paths: vec![base().join("liboptional.dylib")],
    };
    assert!(CheckReport::new(vec![warning.clone()]).success());
    let error = Error::new("required dependency missing").into_diagnostic();
    let json = serde_json::to_string(&error).unwrap();
    assert_eq!(serde_json::from_str::<Diagnostic>(&json).unwrap(), error);
    let mut report = CheckReport::new(vec![warning, error]);
    assert!(!report.success());
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["success"], false);
    assert_eq!(json["findings"].as_array().unwrap().len(), 2);
    report.findings.retain(|f| f.severity == Severity::Warning);
    assert!(report.success());
    assert_eq!(serde_json::to_value(&report).unwrap()["success"], true);
}

#[test]
fn destination_case_collisions_depend_on_target_not_build_host() {
    for rid in [
        "linux-x64",
        "linux-arm64",
        "osx-x64",
        "osx-arm64",
        "win-x64",
        "win-arm64",
    ] {
        let case_sensitive = rid.starts_with("linux-");
        let text = format!("schema_version = 1\ntarget = '{rid}'\noutput = 'bundle'");
        let config = config_from(&text).unwrap();
        let result = Plan::new(
            config,
            vec![planned_file("LibFoo"), planned_file("libfoo")],
            vec![],
        );
        assert_eq!(result.is_ok(), case_sensitive, "{rid}: {result:?}");
        let extras = format!(
            "{text}\n[[extras]]\nsource = 'one'\nkind = 'data'\ndestination = 'LibFoo'\n[[extras]]\nsource = 'two'\nkind = 'data'\ndestination = 'libfoo'"
        );
        assert_eq!(config_from(&extras).is_ok(), case_sensitive, "{rid}");
    }
}

#[test]
fn saved_plan_with_changed_or_missing_policy_version_requires_replanning() {
    let mut plan: serde_json::Value =
        serde_json::from_str(&sample_plan().to_json().unwrap()).unwrap();
    for version in [Some(1), Some(3), None] {
        if let Some(version) = version {
            plan["policy_version"] = version.into();
        } else {
            plan.as_object_mut().unwrap().remove("policy_version");
        }
        let error = Plan::from_json(&plan.to_string()).unwrap_err().to_string();
        assert!(error.contains("policy data changed"), "{error}");
        assert!(error.contains("current version 4"), "{error}");
        assert!(error.contains("re-run libferry plan"), "{error}");
    }
}

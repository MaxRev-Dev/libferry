//! The saved plan format and the checks on hand-made plans.

use crate::config::{Config, ConfigPatch, Preset};
use crate::model::{
    DependencyResolution, Edits, FileKind, FileRole, ImportKind, ImportRename, Plan, PlannedFile,
    ResolvedImport,
};
use std::path::{Path, PathBuf};

fn base() -> PathBuf {
    std::env::current_dir().unwrap().join("contract-input")
}

fn config_from(text: &str) -> Result<Config, crate::Error> {
    let base = base();
    let file = ConfigPatch::from_toml(text, &base)?;
    Config::merge(&Preset::flat()?, Some(file), ConfigPatch::default(), &base)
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

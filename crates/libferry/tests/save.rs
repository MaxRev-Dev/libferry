//! The documented flow with a bare plan file name. It changes the current folder
//! of the process, so it must stay the only test in this file.

use libferry::config::{Config, ConfigPatch, Preset};
use libferry::{Plan, apply, check, plan};
use std::path::Path;

#[test]
fn plan_saved_under_a_bare_name_can_be_read_and_applied() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    std::env::set_current_dir(temp.path()).unwrap();
    let input = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/binaries/linux-x64");
    let overrides = ConfigPatch::from_toml(
        "schema_version = 1\ntarget = 'linux-x64'\noutput = 'bundle'\nsearch_roots = ['.']\n[[seeds]]\npath = 'liba.so'",
        &input,
    )
    .unwrap();
    let overrides = ConfigPatch {
        output: Some("bundle".into()),
        ..overrides
    };
    let config = Config::merge(&Preset::flat().unwrap(), None, overrides, &root).unwrap();

    let planned = plan(&config).unwrap();
    planned.save(Path::new("plan.json")).unwrap();
    assert!(planned.save(Path::new("plan.json")).is_err());
    let saved = Plan::from_json(&std::fs::read_to_string(root.join("plan.json")).unwrap());
    let saved = saved.unwrap();
    assert_eq!(saved, planned);
    apply(&saved).unwrap();
    assert!(check(&saved.config).unwrap().success());
}

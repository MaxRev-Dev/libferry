use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

fn invoke(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_libferry"))
        .args(args)
        .output()
        .unwrap()
}

fn success(args: &[&str]) {
    let result = invoke(args);
    assert!(result.status.success(), "{args:?}: {result:?}");
}

fn s(path: &Path) -> &str {
    path.to_str().unwrap()
}

#[test]
fn cli_workflow_is_deterministic_and_standalone() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../libferry/tests/fixtures/binaries/linux-arm64")
        .canonicalize()
        .unwrap();
    let seed = fixture.join("liba.so");
    let bundle = root.join("bundle");
    let p1 = root.join("one.json");
    let p2 = root.join("two.json");
    for path in [&p1, &p2] {
        success(&[
            "plan",
            "--target",
            "linux-arm64",
            "--seed",
            s(&seed),
            "--search-root",
            s(&fixture),
            "--output",
            s(&bundle),
            "--plan-file",
            s(path),
        ]);
    }
    assert_eq!(fs::read(&p1).unwrap(), fs::read(&p2).unwrap());
    assert!(!bundle.exists());
    assert!(
        !invoke(&[
            "plan",
            "--target",
            "linux-arm64",
            "--seed",
            s(&seed),
            "--search-root",
            s(&fixture),
            "--output",
            s(&bundle),
            "--plan-file",
            s(&p1)
        ])
        .status
        .success()
    );
    success(&["apply", "--plan-file", s(&p1)]);
    assert!(!invoke(&["apply", "--plan-file", s(&p1)]).status.success());
    let moved = root.join("moved");
    fs::rename(&bundle, &moved).unwrap();
    let result = invoke(&[
        "check",
        "--target",
        "linux-arm64",
        "--output",
        s(&moved),
        "--json",
    ]);
    assert!(result.status.success(), "{result:?}");
    assert!(String::from_utf8_lossy(&result.stdout).contains("\"success\": true"));
    fs::remove_file(moved.join("libb.so.1")).unwrap();
    let result = invoke(&[
        "check",
        "--target",
        "linux-arm64",
        "--output",
        s(&moved),
        "--json",
    ]);
    assert!(!result.status.success(), "{result:?}");
    assert!(String::from_utf8_lossy(&result.stdout).contains("libb.so.1"));
}

#[test]
fn cli_invalid_args_use_exit_two_and_failed_plan_writes_nothing() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("plan.json");
    let output = temp.path().join("bundle");
    assert_eq!(
        invoke(&["plan", "--target", "linux-musl-arm64"])
            .status
            .code(),
        Some(2)
    );
    let result = invoke(&[
        "plan",
        "--target",
        "linux-arm64",
        "--seed",
        s(&temp.path().join("missing.so")),
        "--output",
        s(&output),
        "--plan-file",
        s(&path),
    ]);
    assert!(!result.status.success());
    assert!(!path.exists());
    assert!(!output.exists());
}

#[test]
fn cli_rename_flags_override_config_and_apply_saved_decisions() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../libferry/tests/fixtures/binaries/linux-arm64")
        .canonicalize()
        .unwrap();
    let config = root.join("config.toml");
    fs::write(
        &config,
        "schema_version = 1\n[rename]\nmode = 'hash'\nkeep = ['libb.so.*']\n",
    )
    .unwrap();
    for mode in ["suffix", "hash", "none"] {
        let bundle = root.join(mode);
        let plan = root.join(format!("{mode}.json"));
        let seed = fixture.join("liba.so");
        let args = [
            "plan",
            "--target",
            "linux-arm64",
            "--seed",
            s(&seed),
            "--search-root",
            s(&fixture),
            "--output",
            s(&bundle),
            "--plan-file",
            s(&plan),
            "--config",
            s(&config),
            "--rename",
            mode,
            "--keep",
            "libc-fixture.so.*",
            "--keep",
            "liba.so",
        ];
        if mode == "suffix" {
            assert_eq!(invoke(&args).status.code(), Some(2), "suffix is required");
            let mut args = args.to_vec();
            args.extend(["--suffix=-maxrev"]);
            success(&args);
        } else {
            success(&args);
        }
        let p = libferry::Plan::from_json(&fs::read_to_string(&plan).unwrap()).unwrap();
        assert_eq!(p.config.rename.keep, ["libc-fixture.so.*", "liba.so"]);
        let b = p
            .files
            .iter()
            .find(|f| f.source.ends_with("libb.so.1"))
            .unwrap();
        let expected = match mode {
            "suffix" => "libb-maxrev.so.1".into(),
            "hash" => format!("libb-{}.so.1", &b.sha256[..16]),
            _ => "libb.so.1".into(),
        };
        assert_eq!(b.destination, expected);
        success(&["apply", "--plan-file", s(&plan)]);
        assert!(bundle.join(expected).exists());
        assert!(bundle.join("liba.so").exists());
        assert!(bundle.join("libc-fixture.so.1").exists());
        success(&["check", "--target", "linux-arm64", "--output", s(&bundle)]);
    }
}

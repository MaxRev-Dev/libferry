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
    let mut saved = libferry::Plan::from_json(&fs::read_to_string(&p1).unwrap()).unwrap();
    let mut warning = libferry::Error::new("planned warning for test").into_diagnostic();
    warning.severity = libferry::model::Severity::Warning;
    saved.warnings.push(warning);
    fs::write(&p1, saved.to_json().unwrap()).unwrap();
    let result = invoke(&["apply", "--plan-file", s(&p1)]);
    assert!(result.status.success(), "{result:?}");
    assert!(String::from_utf8_lossy(&result.stderr).contains("warning: planned warning for test"));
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
    assert_eq!(result.status.code(), Some(1), "{result:?}");
    assert!(String::from_utf8_lossy(&result.stdout).contains("libb.so.1"));
    let result = invoke(&["check", "--target", "linux-arm64", "--output", s(&moved)]);
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(stderr.contains("error: "), "{stderr}");
    assert!(
        stderr.contains("Bundle check failed: 1 errors, 0 warnings"),
        "{stderr}"
    );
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
            args.extend(["--suffix=-vendor"]);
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
            "suffix" => "libb-vendor.so.1".into(),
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

#[test]
fn suffix_flag_implies_mode_and_conflicting_modes_are_rejected() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../libferry/tests/fixtures/binaries/linux-arm64")
        .canonicalize()
        .unwrap();
    let plan_file = root.join("plan.json");
    let output = root.join("bundle");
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
        s(&output),
        "--plan-file",
        s(&plan_file),
        "--suffix=-vendor",
    ];
    let mut conflicting = args.to_vec();
    conflicting.extend(["--rename", "hash"]);
    assert_eq!(invoke(&conflicting).status.code(), Some(2));
    success(&args);
    let plan = libferry::Plan::from_json(&fs::read_to_string(plan_file).unwrap()).unwrap();
    assert_eq!(
        plan.config.rename.mode,
        libferry::config::RenameMode::Suffix
    );
    assert!(
        plan.files
            .iter()
            .any(|f| f.destination == "libb-vendor.so.1")
    );
}

#[test]
fn explicit_rename_mode_overrides_config_suffix() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../libferry/tests/fixtures/binaries/linux-arm64")
        .canonicalize()
        .unwrap();
    let config = root.join("config.toml");
    fs::write(
        &config,
        "schema_version = 1\n[rename]\nmode = 'suffix'\nsuffix = '-cfg'\n",
    )
    .unwrap();
    for mode in ["none", "hash"] {
        let plan_file = root.join(format!("{mode}.json"));
        success(&[
            "plan",
            "--target",
            "linux-arm64",
            "--seed",
            s(&fixture.join("liba.so")),
            "--search-root",
            s(&fixture),
            "--output",
            s(&root.join(mode)),
            "--plan-file",
            s(&plan_file),
            "--config",
            s(&config),
            "--rename",
            mode,
        ]);
        let plan = libferry::Plan::from_json(&fs::read_to_string(plan_file).unwrap()).unwrap();
        assert_eq!(plan.config.rename.suffix, None);
        let dependency = plan
            .files
            .iter()
            .find(|f| f.source.ends_with("libb.so.1"))
            .unwrap();
        let expected = if mode == "none" {
            "libb.so.1".into()
        } else {
            format!("libb-{}.so.1", &dependency.sha256[..16])
        };
        assert_eq!(dependency.destination, expected);
    }
}

#[test]
fn cli_accepts_builtin_and_custom_preset_paths() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../libferry/tests/fixtures/binaries/linux-arm64")
        .canonicalize()
        .unwrap();
    let custom = root.join("custom.toml");
    fs::write(
        &custom,
        r#"
schema_version = 1
[targets.linux-arm64.layout]
library_dir = "custom/lib"
executable_dir = "custom/bin"
plugin_dir = "custom/plugins"
data_dir = "custom/data"
[targets.linux-arm64.policy]
ids = ["linux-gnu"]
"#,
    )
    .unwrap();
    let file = root.join("config.toml");
    fs::create_dir(root.join("input")).unwrap();
    fs::write(root.join("input/resource.db"), b"resource bytes").unwrap();
    // CLI target takes precedence over config for preset selection.
    fs::write(
        &file,
        r#"
schema_version = 1
target = "linux-x64"
[[extras]]
source = "input/resource.db"
kind = "data"
destination = "resources/resource.db"
"#,
    )
    .unwrap();
    for (preset, dir) in [
        ("nuget", "runtimes/linux-arm64/native"),
        (s(&custom), "custom/lib"),
    ] {
        let bundle = root.join("bundle");
        let moved = root.join("moved");
        let plan = root.join("plan.json");
        success(&[
            "plan",
            "--preset",
            preset,
            "--target",
            "linux-arm64",
            "--config",
            s(&file),
            "--seed",
            s(&fixture.join("liba.so")),
            "--search-root",
            s(&fixture),
            "--output",
            s(&bundle),
            "--plan-file",
            s(&plan),
        ]);
        success(&["apply", "--plan-file", s(&plan)]);
        fs::rename(&bundle, &moved).unwrap();
        assert!(moved.join(dir).join("liba.so").is_file());
        assert_eq!(
            fs::read(moved.join("resources/resource.db")).unwrap(),
            b"resource bytes"
        );
        success(&[
            "check",
            "--preset",
            preset,
            "--target",
            "linux-arm64",
            "--config",
            s(&file),
            "--output",
            s(&moved),
        ]);
        fs::remove_dir_all(&moved).unwrap();
        fs::remove_file(&plan).unwrap();
    }
}

#[test]
fn macho_plan_has_no_lief_stderr_noise() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../libferry/tests/fixtures/binaries/osx-x64")
        .canonicalize()
        .unwrap();
    let result = invoke(&[
        "plan",
        "--target",
        "osx-x64",
        "--seed",
        s(&fixture.join("liba.dylib")),
        "--search-root",
        s(&fixture),
        "--output",
        s(&root.join("bundle")),
        "--plan-file",
        s(&root.join("plan.json")),
    ]);
    assert!(result.status.success(), "{result:?}");
    assert!(!String::from_utf8_lossy(&result.stderr).contains("Can't read value at offset"));
}

#[test]
fn stale_plan_apply_exits_one_without_output() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../libferry/tests/fixtures/binaries/linux-arm64");
    let input = root.join("input");
    fs::create_dir(&input).unwrap();
    for entry in fs::read_dir(fixtures).unwrap() {
        let entry = entry.unwrap();
        fs::copy(entry.path(), input.join(entry.file_name())).unwrap();
    }
    let seed = input.join("liba.so");
    let output = root.join("bundle");
    let plan = root.join("plan.json");
    success(&[
        "plan",
        "--target",
        "linux-arm64",
        "--seed",
        s(&seed),
        "--search-root",
        s(&input),
        "--output",
        s(&output),
        "--plan-file",
        s(&plan),
    ]);
    let mut bytes = fs::read(&seed).unwrap();
    bytes.push(0);
    fs::write(seed, bytes).unwrap();
    let result = invoke(&["apply", "--plan-file", s(&plan)]);
    assert_eq!(result.status.code(), Some(1), "{result:?}");
    assert!(String::from_utf8_lossy(&result.stderr).contains("stale source"));
    assert!(!output.exists());
}

#[test]
fn win_arm64_plan_apply_and_check_report_pe_edits() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../libferry/tests/fixtures/binaries/win-arm64")
        .canonicalize()
        .unwrap();
    let (bundle, plan) = (root.join("bundle"), root.join("plan.json"));
    let result = invoke(&[
        "plan",
        "--target",
        "win-arm64",
        "--seed",
        s(&fixture.join("a.dll")),
        "--search-root",
        s(&fixture),
        "--suffix=-test",
        "--output",
        s(&bundle),
        "--plan-file",
        s(&plan),
    ]);
    assert!(result.status.success(), "{result:?}");
    let stdout = String::from_utf8_lossy(&result.stdout);
    assert!(stdout.contains("Planned 3 files for win-arm64"), "{stdout}");
    assert!(stdout.contains("PE edits: 0 unchanged"), "{stdout}");
    success(&["apply", "--plan-file", s(&plan)]);
    success(&["check", "--target", "win-arm64", "--output", s(&bundle)]);
    let result = invoke(&["check", "--target", "win-x64", "--output", s(&bundle)]);
    assert_eq!(result.status.code(), Some(1), "{result:?}");
    let help = invoke(&["plan", "--help"]);
    assert!(String::from_utf8_lossy(&help.stdout).contains("win-arm64"));
}

#[test]
fn check_reports_unrenamed_copies_with_the_rename_flags_of_plan() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../libferry/tests/fixtures/binaries/linux-arm64")
        .canonicalize()
        .unwrap();
    let stage = |name: &str, flag: &str| {
        let (bundle, plan) = (root.join(name), root.join(format!("{name}.json")));
        success(&[
            "plan",
            "--target",
            "linux-arm64",
            "--seed",
            s(&fixture.join("liba.so")),
            "--search-root",
            s(&fixture),
            flag,
            "--output",
            s(&bundle),
            "--plan-file",
            s(&plan),
        ]);
        success(&["apply", "--plan-file", s(&plan)]);
        bundle
    };
    let old = stage("old", "--rename=none");
    for flag in ["--suffix=-vendor", "--rename=hash"] {
        let bundle = stage(&flag.replace(['-', '='], ""), flag);
        let check = |flags: &[&str]| {
            let mut args = vec!["check", "--target", "linux-arm64", "--output", s(&bundle)];
            args.extend(flags);
            let result = invoke(&args);
            (
                result.status.code().unwrap(),
                String::from_utf8(result.stdout).unwrap(),
                String::from_utf8(result.stderr).unwrap(),
            )
        };
        let (code, _, stderr) = check(&[flag]);
        assert_eq!((code, &*stderr), (0, ""), "nothing is left over yet");
        // This library has no dependencies, so nothing else is wrong.
        let name = "libc-fixture.so.1";
        fs::copy(old.join(name), bundle.join(name)).unwrap();
        // Without rename settings, a suffix is not guessed.
        let (code, _, stderr) = check(&[]);
        assert_eq!((code, &*stderr), (0, ""));
        let (code, stdout, stderr) = check(&[flag]);
        assert_eq!(code, 0);
        assert!(stdout.contains("Bundle check passed"), "{stdout}");
        assert_eq!(stderr.lines().count(), 1, "{stderr}");
        assert!(stderr.starts_with("warning: unrenamed copy left beside libc-fixture-"));
        assert!(stderr.contains("libc-fixture.so.1)"), "{stderr}");
        let (code, stdout, stderr) = check(&[flag, "--json"]);
        assert_eq!((code, &*stderr), (0, ""));
        let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(report["success"], true);
        let findings = report["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0]["severity"], "warning");
        assert_eq!(findings[0]["target"], "linux-arm64");
        let binary = Path::new(findings[0]["binary"].as_str().unwrap());
        assert_eq!(binary, bundle.join(name));
        let (code, _, stderr) = check(&[flag, "--keep", "libc-*.so.*"]);
        assert_eq!((code, &*stderr), (0, ""));
        // An error still fails the check, with the warning counted beside it.
        fs::remove_file(bundle.join("liba.so")).unwrap();
        fs::write(bundle.join("liba.so"), b"not a library").unwrap();
        let (code, _, stderr) = check(&[flag]);
        assert_eq!(code, 1);
        assert!(stderr.contains("1 errors, 1 warnings"), "{stderr}");
    }
    for flags in [["--suffix=vendor", "--json"], ["--rename=suffix", "--json"]] {
        let mut args = vec!["check", "--target", "linux-arm64", "--output", s(&old)];
        args.extend(flags);
        assert_eq!(invoke(&args).status.code(), Some(2), "{flags:?}");
    }
}

#[test]
fn plan_and_apply_print_the_warning_about_two_versions() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../libferry/tests/fixtures/binaries/linux-x64/libc-fixture.so.1");
    let input = root.join("input");
    fs::create_dir(&input).unwrap();
    let (first, second) = (input.join("libfoo.so.1"), input.join("libfoo.so.2"));
    fs::copy(&source, &first).unwrap();
    fs::copy(&source, &second).unwrap();
    let (bundle, plan) = (root.join("bundle"), root.join("plan.json"));
    let planned = invoke(&[
        "plan",
        "--target",
        "linux-x64",
        "--seed",
        s(&first),
        "--seed",
        s(&second),
        "--output",
        s(&bundle),
        "--plan-file",
        s(&plan),
    ]);
    let applied = invoke(&["apply", "--plan-file", s(&plan)]);
    let checked = invoke(&["check", "--target", "linux-x64", "--output", s(&bundle)]);
    for result in [planned, applied, checked] {
        assert_eq!(result.status.code(), Some(0), "{result:?}");
        let stderr = String::from_utf8(result.stderr).unwrap();
        assert_eq!(stderr.lines().count(), 1, "{stderr}");
        assert!(
            stderr.starts_with(
                "warning: more than one version of a library: libfoo.so.1, libfoo.so.2;"
            ),
            "{stderr}"
        );
    }
}

#[test]
fn search_path_option_works_as_a_flag_and_in_the_config_file() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../libferry/tests/fixtures/binaries/linux-arm64")
        .canonicalize()
        .unwrap();
    let seed = fixture.join("fixture");
    let config = root.join("config.toml");
    fs::write(
        &config,
        "schema_version = 1\nomit_executable_search_path = true\n",
    )
    .unwrap();
    let flag = ["--omit-executable-search-path"];
    let file = ["--config", s(&config)];
    for (name, option) in [
        ("default", &[][..]),
        ("flag", &flag[..]),
        ("file", &file[..]),
    ] {
        let bundle = root.join(name);
        let plan = root.join(format!("{name}.json"));
        let common = ["--target", "linux-arm64", "--preset", "appdir"];
        let mut args = vec!["plan"];
        args.extend(common);
        args.extend(["--seed", s(&seed), "--search-root", s(&fixture)]);
        args.extend(["--output", s(&bundle), "--plan-file", s(&plan)]);
        args.extend(option);
        success(&args);
        let saved = libferry::Plan::from_json(&fs::read_to_string(&plan).unwrap()).unwrap();
        let omitted = name != "default";
        assert_eq!(saved.config.omit_executable_search_path, omitted);
        success(&["apply", "--plan-file", s(&plan)]);

        for (option, accepts) in [
            (&[][..], !omitted),
            (&flag[..], omitted),
            (&file[..], omitted),
        ] {
            let mut args = vec!["check", "--output", s(&bundle)];
            args.extend(common);
            args.extend(option);
            let result = invoke(&args);
            let expected = if accepts { 0 } else { 1 };
            assert_eq!(result.status.code(), Some(expected), "{args:?}: {result:?}");
        }
    }
}

#[test]
fn version_names_the_program() {
    let output = Command::new(env!("CARGO_BIN_EXE_libferry"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim(),
        concat!("libferry ", env!("CARGO_PKG_VERSION"))
    );
}

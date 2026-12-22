use libferry::backend::LiefBackend;
use libferry::config::{ConfigPatch, Preset, RenameMode, Seed};
use libferry::model::{PeEditBackend, SignatureState};
use libferry::{Config, EditingBackend, Target, apply, check, plan};
use std::path::PathBuf;

fn gdal_version() -> String {
    std::env::var("GDAL_VERSION").unwrap_or_else(|_| "3.13.3.580".into())
}

fn skip(reason: impl std::fmt::Display) {
    assert!(
        std::env::var("LIBFERRY_REQUIRE_REAL").as_deref() != Ok("1"),
        "required real binary fixture unavailable: {reason}"
    );
    eprintln!("SKIP {reason}");
}

#[test]
fn cached_gdal_closures_for_all_rids() {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    let version = gdal_version();
    let requested =
        std::env::var("LIBFERRY_TEST_RID")
            .ok()
            .map(|rid| match rid.parse::<Target>().unwrap() {
                // GDAL has no win-arm64 package. Any host can bundle the x64 one.
                Target::WinArm64 => Target::WinX64,
                target => target,
            });
    for (rid, package, entry) in [
        ("linux-x64", "linuxruntime.minimal.x64", "libgdal.so.39"),
        ("linux-arm64", "linuxruntime.minimal.arm64", "libgdal.so.39"),
        ("osx-x64", "macosruntime.minimal.x64", "libgdal.39.dylib"),
        (
            "osx-arm64",
            "macosruntime.minimal.arm64",
            "libgdal.39.dylib",
        ),
        ("win-x64", "windowsruntime.minimal", "gdal.dll"),
    ] {
        if requested.is_some_and(|target| target.to_string() != rid) {
            continue;
        }
        let Some(input) = home.as_ref().map(|h| {
            h.join(".nuget/packages")
                .join(format!("maxrev.gdal.{package}"))
                .join(&version)
                .join("runtimes")
                .join(rid)
                .join("native")
        }) else {
            skip(format_args!("{rid}: no home directory"));
            continue;
        };
        if !input.join(entry).is_file() {
            skip(format_args!(
                "{rid}: cached GDAL {version} missing at {}",
                input.display()
            ));
            continue;
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let mut config = Config::merge(
            &Preset::flat().unwrap(),
            None,
            ConfigPatch {
                target: Some(rid.parse::<Target>().unwrap()),
                output: Some(root.join("bundle")),
                search_roots: Some(vec![input.clone()]),
                seeds: Some(vec![Seed {
                    path: input.join(entry),
                    role: None,
                    destination: None,
                }]),
                ..Default::default()
            },
            &root,
        )
        .unwrap();
        config.rename.mode = RenameMode::Suffix;
        config.rename.suffix = Some("-test".into());
        if config.target == Target::WinX64 {
            if let Some(root) = std::env::var_os("LIBFERRY_TEST_REDIST_ROOT") {
                config
                    .redist_roots
                    .push(PathBuf::from(root).canonicalize().unwrap());
            } else if !input.join("vcomp140.dll").is_file() {
                // This exact cached package may omit a required VC runtime.
                // Confirm that it fails rather than classifying VC as system.
                let error = plan(&config).unwrap_err();
                assert_eq!(
                    error
                        .0
                        .dependency
                        .as_deref()
                        .map(str::to_ascii_lowercase)
                        .as_deref(),
                    Some("vcomp140.dll")
                );
                skip(format_args!(
                    "{rid} full closure: cached package lacks vcomp140.dll; supply LIBFERRY_TEST_REDIST_ROOT (correctly refused: {error})"
                ));
                continue;
            }
        }
        let bundle = plan(&config).unwrap_or_else(|e| panic!("{rid} plan: {e}"));
        assert!(bundle.files.len() > 20);
        apply(&bundle).unwrap_or_else(|e| panic!("{rid} apply: {e}"));
        assert!(check(&config).unwrap().success());
        let renamed = bundle
            .files
            .iter()
            .filter(|f| {
                f.source
                    .file_name()
                    .is_some_and(|n| n != f.destination.as_str())
            })
            .count();
        assert!(renamed > 0, "{rid}: suffix mode renamed no files");
        println!(
            "{rid}: {} bundled, {} renamed, {} in-place, {} appended section, {} padding, {} rebuild, {} signed",
            bundle.files.len(),
            renamed,
            bundle
                .files
                .iter()
                .filter(|f| f.edits.pe_backend == Some(PeEditBackend::InPlace))
                .count(),
            bundle
                .files
                .iter()
                .filter(|f| f.edits.pe_backend == Some(PeEditBackend::AppendedSection))
                .count(),
            bundle
                .files
                .iter()
                .filter(|f| f.edits.pe_backend == Some(PeEditBackend::SectionPadding))
                .count(),
            bundle
                .files
                .iter()
                .filter(|f| f.edits.pe_backend == Some(PeEditBackend::LiefRebuild))
                .count(),
            bundle.files.iter().filter(|f| f.sign).count()
        );
    }
}

#[test]
fn cached_signed_pe_is_copied_unchanged_or_requires_consent() {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    let Some(input) = home.map(|h| {
        h.join(".nuget/packages/maxrev.gdal.windowsruntime.minimal")
            .join(gdal_version())
            .join("runtimes/win-x64/native")
    }) else {
        skip("signed PE: home unavailable");
        return;
    };
    let source = input.join("vcruntime140.dll");
    if !source.is_file() {
        skip("signed PE: cached fixture absent");
        return;
    }
    let original = LiefBackend.inspect(&source, Target::WinX64).unwrap();
    if original.signature != SignatureState::Present {
        skip("signed PE: cached vcruntime140.dll has no certificate table");
        return;
    }
    let original_bytes = std::fs::read(&source).unwrap();
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let mut config = Config::merge(
        &Preset::flat().unwrap(),
        None,
        ConfigPatch {
            target: Some(Target::WinX64),
            output: Some(root.join("unchanged")),
            search_roots: Some(vec![input]),
            seeds: Some(vec![Seed {
                path: source.clone(),
                role: None,
                destination: None,
            }]),
            ..Default::default()
        },
        &root,
    )
    .unwrap();
    let copied = plan(&config).unwrap();
    apply(&copied).unwrap();
    assert_eq!(
        std::fs::read(config.output.join("vcruntime140.dll")).unwrap(),
        original_bytes
    );
    // A vendor may distribute the signed DLL under a different filename
    // from its export table name. Copying it without renaming the file
    // must not require signature-loss consent.
    let alias_dir = root.join("alias-input");
    std::fs::create_dir(&alias_dir).unwrap();
    let alias = alias_dir.join("vendor.dll");
    std::fs::copy(&source, &alias).unwrap();
    config.seeds[0].path = alias;
    config.output = root.join("alias-bundle");
    let copied_alias = plan(&config).unwrap();
    apply(&copied_alias).unwrap();
    assert_eq!(
        std::fs::read(config.output.join("vendor.dll")).unwrap(),
        original_bytes
    );
    assert!(check(&config).unwrap().success());
    config.seeds[0].path = source.clone();
    config.output = root.join("consented");
    config.seeds[0].destination = Some("vc-test.dll".into());
    let error = plan(&config).unwrap_err();
    assert!(error.to_string().contains("signature-loss consent"));
    assert!(!config.output.exists());
    config.allow_pe_signature_loss = true;
    let renamed = plan(&config).unwrap();
    let entry = renamed
        .files
        .iter()
        .find(|f| f.destination == "vc-test.dll")
        .unwrap();
    assert!(entry.edits.remove_pe_signature);
    assert_eq!(entry.edits.pe_backend, Some(PeEditBackend::InPlace));
    apply(&renamed).unwrap();
    let metadata = LiefBackend
        .inspect(&config.output.join("vc-test.dll"), Target::WinX64)
        .unwrap();
    assert_eq!(metadata.signature, SignatureState::Absent);
    assert_eq!(metadata.self_identity.as_deref(), Some("vc-test.dll"));
    assert_eq!(std::fs::read(source).unwrap(), original_bytes);
    println!(
        "signed cached vcruntime140.dll: unchanged copy, refusal, explicit in-place consent all verified"
    );
}

/// Microsoft ships these DLLs as signed ARM64X images. `msvcp140.dll` imports
/// `vcruntime140.dll`.
#[test]
fn arm64_vc_runtime_is_copied_unchanged_and_never_edited() {
    let target = Target::WinArm64;
    let requested = std::env::var("LIBFERRY_TEST_RID").ok();
    if requested.is_some_and(|rid| rid != target.to_string()) {
        return;
    }
    let Some(redist) = std::env::var_os("LIBFERRY_TEST_ARM64_REDIST_ROOT") else {
        skip("ARM64 VC runtime: LIBFERRY_TEST_ARM64_REDIST_ROOT is not set");
        return;
    };
    let redist = PathBuf::from(redist).canonicalize().unwrap();
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let mut config = Config::merge(
        &Preset::flat().unwrap(),
        None,
        ConfigPatch {
            target: Some(target),
            output: Some(root.join("bundle")),
            redist_roots: Some(vec![redist.clone()]),
            seeds: Some(vec![Seed {
                path: redist.join("msvcp140.dll"),
                role: None,
                destination: None,
            }]),
            ..Default::default()
        },
        &root,
    )
    .unwrap();
    config.rename.mode = RenameMode::Suffix;
    config.rename.suffix = Some("-test".into());
    let bundle = plan(&config).unwrap();
    assert_eq!(bundle.files.len(), 2);
    apply(&bundle).unwrap();
    assert!(check(&config).unwrap().success());
    for file in &bundle.files {
        assert_eq!(
            std::fs::read(&file.source).unwrap(),
            std::fs::read(config.output.join(&file.destination)).unwrap()
        );
    }
    let runtime = config.output.join("msvcp140.dll");
    if cfg!(all(windows, target_arch = "aarch64")) {
        let result = std::process::Command::new("python")
            .arg("-c")
            .arg("import ctypes,sys; ctypes.WinDLL(sys.argv[1],winmode=0x1100)")
            .arg(&runtime)
            .current_dir(&root)
            .status()
            .unwrap();
        assert!(result.success());
    } else {
        eprintln!("NOT LOADED: this host cannot load win-arm64 DLLs");
    }
    // Even with consent to drop the signature, the file must not be edited.
    config.output = root.join("edited");
    config.allow_pe_signature_loss = true;
    config.seeds[0].destination = Some("renamed.dll".into());
    let error = plan(&config).unwrap_err().to_string();
    assert!(error.contains("ARM64X"), "{error}");
    println!("ARM64 VC runtime: ARM64X files copied unchanged, edit refused");
}

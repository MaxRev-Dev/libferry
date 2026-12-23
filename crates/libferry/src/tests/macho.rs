use crate::backend::{EditingBackend, LiefBackend, SignatureState};
use crate::config::{ConfigPatch, Preset, RenameMode, Seed};
use crate::{Config, ErrorKind, Target, apply, check, plan};
use std::{fs, path::Path};

#[test]
fn fat_input_selects_only_requested_arch_and_signs_renamed_closure() {
    for target in [Target::OsxArm64, Target::OsxX64] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let input = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/binaries/osx-fat");
        let mut config = Config::merge(
            &Preset::flat().unwrap(),
            None,
            ConfigPatch {
                target: Some(target),
                output: Some(root.join("bundle")),
                search_roots: Some(vec![input.clone()]),
                seeds: Some(vec![Seed {
                    path: input.join("fixture"),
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
        assert_eq!(bundle.files.len(), 4);
        assert!(
            bundle
                .files
                .iter()
                .all(|f| f.sign && f.edits.select_slice == Some(target.architecture()))
        );
        apply(&bundle).unwrap();
        assert!(check(&config).unwrap().success());
        for file in &bundle.files {
            let path = config.output.join(&file.destination);
            let metadata = LiefBackend.inspect(&path, target).unwrap();
            assert!(!metadata.fat_input);
            assert_eq!(metadata.signature, SignatureState::Valid);
        }
        if cfg!(target_os = "macos")
            && ((cfg!(target_arch = "aarch64") && target == Target::OsxArm64)
                || (cfg!(target_arch = "x86_64") && target == Target::OsxX64))
        {
            assert!(
                std::process::Command::new(config.output.join("fixture"))
                    .current_dir(&root)
                    .env_clear()
                    .status()
                    .unwrap()
                    .success()
            );
        }
        let victim = config.output.join("liba-test.dylib");
        let mut bytes = fs::read(&victim).unwrap();
        bytes[24] ^= 1;
        fs::write(victim, bytes).unwrap();
        assert!(!check(&config).unwrap().success());
    }
}

#[test]
fn wrong_thin_architecture_is_rejected() {
    let source =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/binaries/osx-arm64/liba.dylib");
    assert!(LiefBackend.inspect(&source, Target::OsxX64).is_err());
    assert!(LiefBackend.inspect(&source, Target::OsxArm64).is_ok());
}

/// LIEF 1.0.0's weak_dylib constructor crashes through its Rust bridge.
/// Add a synthetic weak edge in the trusted fixture's reserved header
/// padding for static tests only (this variant is never executed).
fn add_weak_import(path: &Path, name: &str) {
    let mut bytes = fs::read(path).unwrap();
    let get = |offset: usize| u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
    let commands = get(16);
    let commands_size = get(20);
    let name = [name.as_bytes(), b"\0"].concat();
    let command_size = (24 + name.len()).next_multiple_of(8);
    let offset = 32 + commands_size as usize;
    assert!(bytes[offset..offset + command_size].iter().all(|b| *b == 0));
    bytes[offset..offset + 4].copy_from_slice(&0x80000018u32.to_le_bytes());
    bytes[offset + 4..offset + 8].copy_from_slice(&(command_size as u32).to_le_bytes());
    bytes[offset + 8..offset + 12].copy_from_slice(&24u32.to_le_bytes());
    bytes[offset + 24..offset + 24 + name.len()].copy_from_slice(&name);
    bytes[16..20].copy_from_slice(&(commands + 1).to_le_bytes());
    bytes[20..24].copy_from_slice(&(commands_size + command_size as u32).to_le_bytes());
    fs::write(path, bytes).unwrap();
}

/// One thin library without a search path and the given weak import, as a seed.
fn weak_import_setup(root: &Path, name: &str) -> Config {
    use crate::config::MachoIdentityStyle;
    use lief::macho::{FatBinary, commands::LoadCommandTypes};
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/binaries/osx-arm64");
    let input = root.join("input");
    fs::create_dir(&input).unwrap();
    let entry = input.join("libc-fixture.1.dylib");
    fs::copy(fixtures.join("libc-fixture.1.dylib"), &entry).unwrap();
    let fat = FatBinary::parse(&entry).unwrap();
    let mut binary = fat.iter().next().unwrap();
    binary.remove_commands_by_type(LoadCommandTypes::Rpath);
    binary.write(&entry);
    add_weak_import(&entry, name);
    let overrides = ConfigPatch {
        target: Some(Target::OsxArm64),
        output: Some(root.join("bundle")),
        seeds: Some(vec![Seed::new(entry)]),
        ..Default::default()
    };
    let mut config = Config::merge(&Preset::flat().unwrap(), None, overrides, root).unwrap();
    config.layout.macho_identity_style = MachoIdentityStyle::Rpath;
    config
}

#[test]
fn weak_import_with_an_unsafe_planned_search_path_is_an_invalid_plan() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let config = weak_import_setup(&root, "@rpath/absent.dylib");
    let mut bundle = plan(&config).unwrap();
    bundle.files[0].edits.lookup_paths = Some(vec!["@loader_path/..".into()]);
    let error = apply(&bundle).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidPlan, "{error}");
    assert!(error.to_string().contains("escapes bundle"), "{error}");
}

#[test]
fn weak_import_found_by_only_one_of_two_importers_is_a_conflict() {
    use lief::macho::{FatBinary, commands::RPath};
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let mut config = weak_import_setup(&root, "@rpath/libb.1.dylib");
    // The second seed loads the first and gives it a search path with the library.
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/binaries/osx-arm64");
    let deps = root.join("input/deps");
    fs::create_dir(&deps).unwrap();
    fs::copy(fixtures.join("libb.1.dylib"), deps.join("libb.1.dylib")).unwrap();
    let importer = root.join("input/importer.dylib");
    fs::copy(fixtures.join("libb.1.dylib"), &importer).unwrap();
    let fat = FatBinary::parse(&importer).unwrap();
    let mut binary = fat.iter().next().unwrap();
    for path in ["@loader_path/deps", "@loader_path"] {
        binary.add_command(RPath::new(path)).unwrap();
    }
    binary.write(&importer);
    config.seeds.push(Seed::new(importer));
    let error = plan(&config).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Conflict, "{error}");
    assert!(
        error.to_string().contains("across loader contexts"),
        "{error}"
    );
}

#[test]
fn loader_chain_paths_executable_context_and_optional_weak_edges() {
    use crate::config::MachoIdentityStyle;
    use lief::macho::{
        self,
        commands::{Command, Commands, LoadCommandTypes, RPath},
    };
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let input = root.join("input");
    let deps = input.join("deps");
    fs::create_dir_all(&deps).unwrap();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/binaries/osx-arm64");
    let entry = input.join("liba.dylib");
    fs::copy(fixtures.join("liba.dylib"), &entry).unwrap();
    for name in ["libb.1.dylib", "libc-fixture.1.dylib"] {
        fs::copy(fixtures.join(name), deps.join(name)).unwrap();
    }
    let fat = macho::FatBinary::parse(&entry).unwrap();
    let mut binary = fat.iter().next().unwrap();
    for cmd in binary.commands() {
        if let Commands::Dylib(mut d) = cmd
            && matches!(d.command_type(), LoadCommandTypes::LoadDylib)
            && d.name().ends_with("libb.1.dylib")
        {
            d.set_name("@executable_path/deps/libb.1.dylib");
        }
    }
    binary.remove_commands_by_type(LoadCommandTypes::Rpath);
    binary.add_command(RPath::new("@loader_path/deps")).unwrap();
    binary.write(&entry);
    add_weak_import(&entry, "@loader_path/absent.dylib");
    let mut config = Config::merge(
        &Preset::flat().unwrap(),
        None,
        ConfigPatch {
            target: Some(Target::OsxArm64),
            output: Some(root.join("bundle")),
            seeds: Some(vec![Seed {
                path: entry,
                role: None,
                destination: None,
            }]),
            ..Default::default()
        },
        &root,
    )
    .unwrap();
    assert!(
        plan(&config)
            .unwrap_err()
            .to_string()
            .contains("executable context")
    );
    config.executable_context = Some(input.join("host"));
    config.layout.macho_identity_style = MachoIdentityStyle::Rpath;
    let mut collision = config.clone();
    collision.seeds.push(Seed {
        path: deps.join("libc-fixture.1.dylib"),
        role: None,
        destination: Some("Absent.dylib".into()),
    });
    assert!(
        plan(&collision)
            .unwrap_err()
            .to_string()
            .contains("unresolved weak dependency would collide")
    );
    let bundle = plan(&config).unwrap();
    assert_eq!(bundle.files.len(), 3);
    // This deliberately modified signed fixture also receives an invalid
    // signature warning; its weak edge remains a distinct planned warning.
    assert!(bundle.warnings.iter().any(|warning| {
        warning.dependency.as_deref() == Some("@loader_path/absent.dylib")
            && warning.severity == crate::model::Severity::Warning
    }));
    apply(&bundle).unwrap();
    let report = check(&config).unwrap();
    assert!(report.success());
    assert_eq!(report.findings.len(), 1);
    let metadata = LiefBackend
        .inspect(&config.output.join("liba.dylib"), Target::OsxArm64)
        .unwrap();
    assert_eq!(metadata.self_identity.as_deref(), Some("@rpath/liba.dylib"));
    assert_eq!(metadata.rpath, ["@loader_path"]);
}

#[test]
fn unmapped_absolute_macho_rpaths_are_discarded() {
    use lief::macho::{
        self,
        commands::{LoadCommandTypes, RPath},
    };
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/binaries/osx-arm64");
    fs::create_dir(root.join("input")).unwrap();
    let entry = root.join("input/liba.dylib");
    fs::copy(fixtures.join("liba.dylib"), &entry).unwrap();
    let fat = macho::FatBinary::parse(&entry).unwrap();
    let mut binary = fat.iter().next().unwrap();
    binary.remove_commands_by_type(LoadCommandTypes::Rpath);
    for path in ["/build/../lib", "/usr/local//lib"] {
        binary.add_command(RPath::new(path)).unwrap();
    }
    binary.write(&entry);
    let config = Config::merge(
        &Preset::flat().unwrap(),
        None,
        ConfigPatch {
            target: Some(Target::OsxArm64),
            output: Some(root.join("bundle")),
            seeds: Some(vec![Seed {
                path: entry,
                role: None,
                destination: None,
            }]),
            search_roots: Some(vec![fixtures]),
            ..Default::default()
        },
        &root,
    )
    .unwrap();
    assert_eq!(plan(&config).unwrap().files.len(), 3);
}

#[test]
fn standalone_check_rejects_unsigned_macho() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/binaries/osx-x64/libc-fixture.1.dylib");
    let output = root.join("libc-fixture.1.dylib");
    fs::copy(fixture, &output).unwrap();
    let metadata = LiefBackend.inspect(&output, Target::OsxX64).unwrap();
    assert_eq!(metadata.signature, SignatureState::Absent);
    let config = Config::merge(
        &Preset::flat().unwrap(),
        None,
        ConfigPatch {
            target: Some(Target::OsxX64),
            output: Some(root.clone()),
            ..Default::default()
        },
        &root,
    )
    .unwrap();
    assert!(!check(&config).unwrap().success());
}

#[test]
fn invalid_signature_is_resigned_even_when_no_binary_edits_are_needed() {
    use lief::generic::Section;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/binaries/osx-arm64/libc-fixture.1.dylib");
    let mut config = Config::merge(
        &Preset::flat().unwrap(),
        None,
        ConfigPatch {
            target: Some(Target::OsxArm64),
            output: Some(root.join("valid")),
            seeds: Some(vec![Seed {
                path: fixture,
                role: None,
                destination: None,
            }]),
            ..Default::default()
        },
        &root,
    )
    .unwrap();
    apply(&plan(&config).unwrap()).unwrap();
    let source = config.output.join("libc-fixture.1.dylib");
    let fat = lief::macho::FatBinary::parse(&source).unwrap();
    let binary = fat.iter().next().unwrap();
    let text = binary.sections().find(|s| s.name() == "__text").unwrap();
    let mut invalid = fs::read(&source).unwrap();
    invalid[text.offset() as usize] ^= 1;
    fs::write(&source, &invalid).unwrap();
    assert_eq!(
        LiefBackend
            .inspect(&source, Target::OsxArm64)
            .unwrap()
            .signature,
        SignatureState::Invalid
    );
    use crate::sign::{AppleSigner, SigningBackend};
    let reason = AppleSigner.verify(&source).unwrap_err().diagnostic.message;
    let invalid_report = check(&config).unwrap();
    assert!(
        invalid_report
            .findings
            .iter()
            .any(|finding| finding.message.contains(&reason))
    );
    config.seeds[0].path = source.clone();
    config.output = root.join("repaired");
    let bundle = plan(&config).unwrap();
    assert_eq!(bundle.files[0].edits, Default::default());
    assert!(bundle.files[0].sign);
    assert!(bundle.warnings.iter().any(|warning| {
        warning.severity == crate::model::Severity::Warning
            && warning.binary.as_ref() == Some(&source)
            && warning.target == Some(Target::OsxArm64)
            && warning.message.contains("invalid Mach-O signature")
            && warning.message.contains("ad-hoc")
            && warning.message.contains(&reason)
    }));
    apply(&bundle).unwrap();
    assert!(check(&config).unwrap().success());
    assert_eq!(fs::read(source).unwrap(), invalid);
}

#[cfg(unix)]
#[test]
fn published_bundle_root_and_file_are_readable() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/binaries/osx-x64/libc-fixture.1.dylib");
    let config = Config::merge(
        &Preset::flat().unwrap(),
        None,
        ConfigPatch {
            target: Some(Target::OsxX64),
            output: Some(root.join("bundle")),
            seeds: Some(vec![Seed {
                path: source,
                role: None,
                destination: None,
            }]),
            ..Default::default()
        },
        &root,
    )
    .unwrap();
    apply(&plan(&config).unwrap()).unwrap();
    fs::create_dir(root.join("normal")).unwrap();
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&config.output), mode(&root.join("normal")));
    if mode(&root.join("normal")) == 0o755 {
        assert_eq!(mode(&config.output) & 0o055, 0o055);
        assert_eq!(
            mode(&config.output.join("libc-fixture.1.dylib")) & 0o044,
            0o044
        );
    }
}

#[test]
fn rewritten_macho_without_signature_room_is_rejected() {
    use crate::model::Edits;
    use lief::generic::Section;
    use lief::macho::commands::{Command, Commands, LoadCommandTypes};
    let temp = tempfile::tempdir().unwrap();
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/binaries/osx-x64/libc-fixture.1.dylib");
    let path = temp.path().join("tight.dylib");
    fs::copy(&source, &path).unwrap();
    let fat = lief::macho::FatBinary::parse(&path).unwrap();
    let binary = fat.iter().next().unwrap();
    let first_section = binary
        .sections()
        .filter_map(|s| (s.offset() > 0 && s.size() > 0).then_some(s.offset()))
        .min()
        .unwrap();
    let padding = first_section - 32 - u64::from(binary.header().sizeof_cmds());
    let id_size = binary
        .commands()
        .find_map(|c| match c {
            Commands::Dylib(d) if matches!(d.command_type(), LoadCommandTypes::IdDylib) => {
                Some(u64::from(d.size()))
            }
            _ => None,
        })
        .unwrap();
    // Grow LC_ID_DYLIB so the written image keeps only 8 bytes of padding:
    // enough that LIEF does not shift sections, too little for the signer.
    let name_len = id_size + padding - 8 - 24 - 1;
    let prefix = "@loader_path/";
    let edits = Edits {
        self_identity: Some(format!(
            "{prefix}{}",
            "x".repeat(name_len as usize - prefix.len())
        )),
        ..Default::default()
    };
    let error = LiefBackend.edit(&path, Target::OsxX64, &edits).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("insufficient Mach-O header padding for signature command"),
        "{error}"
    );
}

#[test]
fn replacing_non_adhoc_signature_requires_consent() {
    use crate::sign::{AppleSigner, SigningBackend};
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let input = root.join("input");
    fs::create_dir(&input).unwrap();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/binaries/osx-arm64");
    for entry in fs::read_dir(fixtures).unwrap() {
        let entry = entry.unwrap();
        fs::copy(entry.path(), input.join(entry.file_name())).unwrap();
    }
    let signed = input.join("liba.dylib");
    AppleSigner.sign_ad_hoc(&signed).unwrap();
    let mut config = Config::merge(
        &Preset::flat().unwrap(),
        None,
        ConfigPatch {
            target: Some(Target::OsxArm64),
            output: Some(root.join("bundle")),
            search_roots: Some(vec![input.clone()]),
            seeds: Some(vec![Seed {
                path: signed.clone(),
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
    assert!(plan(&config).is_ok());
    let mut bytes = fs::read(&signed).unwrap();
    let offset = bytes
        .windows(4)
        .position(|w| w == [0xfa, 0xde, 0x0c, 0x02])
        .unwrap();
    let flags = u32::from_be_bytes(bytes[offset + 12..offset + 16].try_into().unwrap());
    bytes[offset + 12..offset + 16].copy_from_slice(&(flags & !2).to_be_bytes());
    fs::write(&signed, bytes).unwrap();
    assert!(
        plan(&config)
            .unwrap_err()
            .to_string()
            .contains("signature-loss consent")
    );
    config.allow_macho_signature_loss = true;
    let mut bundle = plan(&config).unwrap();
    assert!(
        bundle
            .files
            .iter()
            .any(|file| file.replaces_macho_signature)
    );
    assert!(
        bundle
            .warnings
            .iter()
            .any(|w| w.message.contains("signature and entitlements"))
    );
    bundle.config.allow_macho_signature_loss = false;
    let saved = serde_json::to_string(&bundle).unwrap();
    let loaded: crate::model::Plan = serde_json::from_str(&saved).unwrap();
    assert!(
        loaded
            .validate()
            .unwrap_err()
            .to_string()
            .contains("Mach-O signature replacement lacks consent")
    );
}

/// Name and target of every indirect (`N_INDR`) symbol, and the file offset of
/// the `n_value` field that locates the target in the string table.
fn indirect_symbols(path: &Path, target: Target) -> Vec<(String, String, usize)> {
    use lief::macho::header::CpuType;
    let cpu = match target {
        Target::OsxX64 => CpuType::X86_64,
        _ => CpuType::ARM64,
    };
    let bytes = fs::read(path).unwrap();
    let fat = lief::macho::FatBinary::parse(path).unwrap();
    let binary = fat.iter().find(|b| b.header().cpu_type() == cpu).unwrap();
    let table = binary.symbol_command().unwrap();
    let base = binary.fat_offset() as usize;
    let strings = &bytes[base + table.strings_offset() as usize..][..table.strings_size() as usize];
    let string = |offset: usize| {
        let string = &strings[offset..];
        let end = string.iter().position(|b| *b == 0).unwrap();
        String::from_utf8(string[..end].to_vec()).unwrap()
    };
    (0..table.numberof_symbols() as usize)
        .map(|index| base + table.symbol_offset() as usize + 16 * index)
        .filter(|at| bytes[at + 4] & 0xee == 0x0a)
        .map(|at| {
            let name = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
            let value = u64::from_le_bytes(bytes[at + 8..at + 16].try_into().unwrap());
            (string(name as usize), string(value as usize), at + 8)
        })
        .collect()
}

#[test]
fn rewriting_preserves_indirect_symbol_targets() {
    let fixtures =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/binaries/osx-reexport");
    for target in [Target::OsxArm64, Target::OsxX64] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        // Bundle from the fat fixture, then from the resulting thin files.
        let mut input = fixtures.clone();
        for output in ["from-fat", "from-thin"] {
            let mut config = Config::merge(
                &Preset::flat().unwrap(),
                None,
                ConfigPatch {
                    target: Some(target),
                    output: Some(root.join(output)),
                    search_roots: Some(vec![input.clone()]),
                    seeds: Some(vec![Seed {
                        path: input.join("libreexport.dylib"),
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
            apply(&plan(&config).unwrap()).unwrap();
            assert!(check(&config).unwrap().success());
            // Read the published file, after signing.
            let symbols: Vec<_> =
                indirect_symbols(&config.output.join("libreexport.dylib"), target)
                    .into_iter()
                    .map(|(name, target, _)| (name, target))
                    .collect();
            assert_eq!(
                symbols,
                [
                    ("_alias_function".into(), "_target_function".into()),
                    ("_target_function".into(), "_target_function".into()),
                ],
                "{target} {output}"
            );
            input = config.output;
        }
    }
}

#[test]
fn indirect_symbol_target_missing_after_rewrite_is_rejected() {
    use crate::model::Edits;
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/binaries/osx-reexport/libreexport.dylib");
    for target in [Target::OsxArm64, Target::OsxX64] {
        // The first string is a space that no symbol uses as its name, so the
        // rebuilt string table omits it. The second offset is out of range.
        for (value, expected) in [
            (0u64, "indirect symbol \"_alias_function\" target \" \""),
            (u64::MAX, "invalid Mach-O symbol table"),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let path = temp.path().join("libreexport.dylib");
            fs::copy(&fixture, &path).unwrap();
            let (_, _, at) = indirect_symbols(&path, target).swap_remove(0);
            let mut bytes = fs::read(&path).unwrap();
            bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
            fs::write(&path, bytes).unwrap();
            let edits = Edits {
                self_identity: Some("@rpath/renamed.dylib".into()),
                select_slice: Some(target.architecture()),
                ..Default::default()
            };
            let error = LiefBackend
                .edit(&path, target, &edits)
                .unwrap_err()
                .to_string();
            assert!(error.contains(expected), "{error}");
        }
    }
}

#[cfg(unix)]
#[test]
fn macho_paths_use_the_real_directory_of_symlinked_files() {
    use crate::model::Edits;
    use std::os::unix::fs::symlink;
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/binaries/osx-arm64");
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let config = |seed: std::path::PathBuf, output: &str| {
        Config::merge(
            &Preset::flat().unwrap(),
            None,
            ConfigPatch {
                target: Some(Target::OsxArm64),
                output: Some(root.join(output)),
                seeds: Some(vec![Seed {
                    path: seed,
                    role: None,
                    destination: None,
                }]),
                ..Default::default()
            },
            &root,
        )
        .unwrap()
    };
    let link = root.join("link");
    fs::create_dir(&link).unwrap();
    for (dir, token) in [("loader", "@loader_path"), ("exec", "@executable_path")] {
        fs::create_dir(root.join(dir)).unwrap();
        for entry in fs::read_dir(&fixtures).unwrap() {
            let entry = entry.unwrap();
            let path = root.join(dir).join(entry.file_name());
            fs::copy(entry.path(), &path).unwrap();
            let edits = Edits {
                lookup_paths: Some(vec![token.into()]),
                ..Default::default()
            };
            LiefBackend.edit(&path, Target::OsxArm64, &edits).unwrap();
        }
    }
    symlink("../loader/liba.dylib", link.join("liba.dylib")).unwrap();
    symlink("../exec/fixture", link.join("fixture")).unwrap();

    let library = config(link.join("liba.dylib"), "library");
    assert_eq!(plan(&library).unwrap().files.len(), 3);
    let executable = config(link.join("fixture"), "executable");
    assert_eq!(plan(&executable).unwrap().files.len(), 4);
    let mut context = config(root.join("exec/liba.dylib"), "context");
    context.executable_context = Some(link.join("fixture"));
    assert_eq!(plan(&context).unwrap().files.len(), 3);

    // A library next to the symlink is not what dyld loads.
    fs::copy(fixtures.join("fixture"), link.join("libb.1.dylib")).unwrap();
    assert!(
        plan(&library)
            .unwrap()
            .files
            .iter()
            .all(|file| file.source.starts_with(root.join("loader")))
    );
}

//! Transactional application of a saved native bundle plan.

use crate::{
    Plan,
    backend::{EditingBackend, LiefBackend},
    check,
    model::{DependencyResolution, Error, FileKind, FileRole, Result},
    plan::{absent_path, in_dir, io_error, leaf, parent_dir, protect_sources, sha256},
    resolve,
};
use std::{fs, path::Path};

fn output_relative(mut error: Error, staging: &Path) -> Error {
    for path in error
        .0
        .binary
        .iter_mut()
        .chain(&mut error.0.attempted_paths)
    {
        if let Ok(relative) = path.strip_prefix(staging) {
            *path = if relative.as_os_str().is_empty() {
                Path::new(".").into()
            } else {
                relative.to_path_buf()
            };
        }
    }
    let prefix = format!("{}{}", staging.display(), std::path::MAIN_SEPARATOR);
    error.0.message = error
        .0
        .message
        .replace(&prefix, "")
        .replace(&staging.display().to_string(), ".");
    error
}

/// Carries out a [`Plan`] and creates its output directory.
///
/// Files are copied to a temporary sibling of the output, edited, signed where
/// recorded and verified with [`check`](crate::check()). Only then is the
/// directory renamed to the output path.
///
/// Guarantees:
///
/// - Dependencies are not resolved again. Only recorded decisions are used.
/// - A source whose path or SHA-256 changed is refused.
/// - An existing output is refused. On Linux and macOS hosts the final rename
///   also refuses to replace one. Other hosts check just before renaming.
/// - On failure no output is published. Sources are never modified.
///
/// # Errors
///
/// Fails when the plan is invalid or empty, the output exists or overlaps
/// inputs, a source is stale, the plan does not match its sources, or copying,
/// editing, signing, verification or publishing fails.
///
/// ```no_run
/// use libferry::Plan;
///
/// let json = std::fs::read_to_string("plan.json")?;
/// libferry::apply(&Plan::from_json(&json)?)?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn apply(plan: &Plan) -> Result<()> {
    plan.validate()?;
    if plan.files.is_empty() {
        return Err(Error::new("cannot apply an empty plan"));
    }
    let output = absent_path(&plan.output_root)?;
    protect_sources(
        &plan.config,
        &output,
        plan.files.iter().map(|f| f.source.clone()),
        false,
    )?;
    let parent = output
        .parent()
        .ok_or_else(|| Error::new("output has no parent"))?;
    let staging = tempfile::Builder::new()
        .prefix(".libferry-")
        .tempdir_in(parent)
        .map_err(|e| io_error("create staging directory", parent, e))?;
    let staged_error = |error| output_relative(error, staging.path());
    for file in &plan.files {
        let extra = plan
            .config
            .extras
            .iter()
            .find(|extra| extra.destination == file.destination);
        if (file.kind == FileKind::Data)
            != extra.is_some_and(|e| e.kind == crate::config::ExtraKind::Data)
            || (extra.is_some_and(|e| e.kind == crate::config::ExtraKind::Plugin)
                && file.role != FileRole::Plugin)
        {
            return Err(Error::new(format!(
                "planned file kind differs from configured extra {}",
                file.destination
            )));
        }
        let staged = staging.path().join(&file.destination);
        let directory = staging.path().join(parent_dir(&file.destination));
        fs::create_dir_all(&directory)
            .map_err(|e| io_error("create staged directory", &directory, e))?;
        let source = resolve::canonical_file(&file.source)?;
        if source != file.source || sha256(&source)? != file.sha256 {
            return Err(Error::new(format!(
                "stale source (path or SHA-256 changed): {}",
                file.source.display()
            )));
        }
        // Reserve the filename exclusively so a case-insensitive filesystem
        // cannot silently overwrite an earlier staged member.
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&staged)
            .map_err(|e| io_error("reserve staged destination", &staged, e))?;
        fs::copy(&source, &staged).map_err(|e| io_error("copy source", &source, e))?;
        if sha256(&staged)? != file.sha256 {
            return Err(Error::new(format!(
                "source changed during copy: {}",
                source.display()
            )));
        }
        if file.kind == FileKind::Data {
            continue;
        }
        // Package caches frequently contain read-only files. Work only on
        // the staging copy, preserving its other permission bits (including
        // execute bits), and give its owner permission to edit it.
        let mut permissions = fs::metadata(&staged)
            .map_err(|e| io_error("inspect staged permissions", &staged, e))?
            .permissions();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            permissions.set_mode(permissions.mode() | 0o200);
        }
        #[cfg(windows)]
        #[allow(
            clippy::permissions_set_readonly_false,
            reason = "Windows clears a file attribute, not Unix mode bits"
        )]
        permissions.set_readonly(false);
        fs::set_permissions(&staged, permissions)
            .map_err(|e| io_error("make staged native file writable", &staged, e))?;
        let original =
            resolve::inspect(&plan.config, &staged, &mut Vec::new()).map_err(staged_error)?;
        if original.role != file.role
            && !(file.role == FileRole::Plugin && original.role == FileRole::Library)
        {
            return Err(Error::new(format!(
                "planned role differs from source {}",
                source.display()
            )));
        }
        let mut recorded: Vec<_> = file.imports.iter().map(|i| (&i.name, i.kind)).collect();
        let mut actual: Vec<_> = original.imports.iter().map(|i| (&i.name, i.kind)).collect();
        recorded.sort();
        actual.sort();
        if recorded != actual {
            return Err(Error::new(format!(
                "planned dependency entries differ from source {}",
                source.display()
            )));
        }
        let must_sign = original.requires_signing(&file.edits);
        if must_sign != file.sign {
            return Err(Error::new(format!(
                "recorded Mach-O signing decision differs from required action: {}",
                file.destination
            )));
        }
        LiefBackend
            .edit(&staged, plan.target, &file.edits)
            .map_err(staged_error)?;
        // Check the exact planned destination in loader order against the
        // actual edited binary, including data files that could otherwise
        // shadow a dependency. Do not project the backend's edit semantics
        // again here or re-resolve against the original input search roots.
        let metadata = if file.edits == crate::model::Edits::default() {
            original
        } else {
            LiefBackend
                .inspect(&staged, plan.target)
                .map_err(staged_error)?
        };
        let find_member = |candidate: &str| {
            let key = plan.target.destination_key(candidate);
            plan.files
                .iter()
                .find(|member| plan.target.destination_key(&member.destination) == key)
        };
        for import in &file.imports {
            let final_name = file
                .edits
                .imports
                .iter()
                .find(|e| e.old_name == import.name && e.kind == import.kind)
                .map_or(import.name.as_str(), |e| e.new_name.as_str());
            match &import.resolution {
                DependencyResolution::Bundled { destination }
                    if crate::plan::name_matches(
                        &plan.config,
                        &file.destination,
                        destination,
                        final_name,
                    ) && plan
                        .config
                        .policy
                        .excluded(plan.target, final_name)?
                        .is_none() =>
                {
                    let selected = crate::check::candidates(
                        &plan.config,
                        &file.destination,
                        &metadata,
                        final_name,
                    )?
                    .iter()
                    .find_map(|candidate| find_member(candidate));
                    if !selected.is_some_and(|member| {
                        member.kind == FileKind::Native && member.destination == *destination
                    }) {
                        return Err(Error::new(format!(
                            "planned lookup does not resolve {final_name} to {destination}"
                        )));
                    }
                }
                DependencyResolution::System { rule }
                    if final_name == import.name
                        && plan
                            .config
                            .policy
                            .excluded(plan.target, &import.name)?
                            .as_ref()
                            == Some(rule) => {}
                DependencyResolution::MissingWeak { .. }
                    if import.kind == crate::model::ImportKind::Weak
                        && plan.target.format() == crate::model::BinaryFormat::MachO
                        && crate::plan::name_matches(
                            &plan.config,
                            &file.destination,
                            &in_dir(parent_dir(&file.destination), leaf(&import.name)),
                            final_name,
                        ) =>
                {
                    if crate::check::candidates(
                        &plan.config,
                        &file.destination,
                        &metadata,
                        final_name,
                    )?
                    .iter()
                    .any(|candidate| find_member(candidate).is_some())
                    {
                        return Err(Error::new(format!(
                            "planned missing weak dependency {final_name} is present in the bundle"
                        )));
                    }
                }
                _ => {
                    return Err(Error::new(format!(
                        "inconsistent planned resolution of {} for {}",
                        import.name, file.destination
                    )));
                }
            }
        }
        if file.sign {
            use crate::sign::{AppleSigner, SigningBackend};
            let mut expected = metadata;
            AppleSigner.sign_ad_hoc(&staged).map_err(staged_error)?;
            expected.signature = crate::backend::SignatureState::Valid;
            expected.signature_error = None;
            let actual = LiefBackend
                .inspect(&staged, plan.target)
                .map_err(staged_error)?;
            if actual.signature != expected.signature {
                return Err(output_relative(
                    Error::new(format!(
                        "Mach-O signature did not verify for {}: {}",
                        file.destination,
                        actual
                            .signature_error
                            .as_deref()
                            .unwrap_or("invalid or absent signature")
                    )),
                    staging.path(),
                ));
            }
            if actual != expected {
                return Err(Error::new(format!(
                    "Mach-O signing changed binary metadata: {}",
                    file.destination
                )));
            }
        }
    }
    let mut staged_config = plan.config.clone();
    staged_config.output = staging.path().to_path_buf();
    let report = check(&staged_config).map_err(staged_error)?;
    if !report.success() {
        let errors = report
            .findings
            .into_iter()
            .filter(|f| f.severity == crate::model::Severity::Error)
            .map(|f| output_relative(Error(f), staging.path()).to_string())
            .collect::<Vec<_>>();
        return Err(Error::new(format!(
            "staged bundle verification failed:\n{}",
            errors.join("\n")
        )));
    }
    // Atomically fail rather than replace an empty output directory created
    // while staging on Linux/macOS. Other hosts use the best-effort check
    // below; the absence check and rename are not a single atomic action.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    rustix::fs::renameat_with(
        rustix::fs::CWD,
        staging.path(),
        rustix::fs::CWD,
        &output,
        rustix::fs::RenameFlags::NOREPLACE,
    )
    .map_err(|e| io_error("publish bundle", &output, e.into()))?;
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        absent_path(&output)?;
        fs::rename(staging.path(), &output).map_err(|e| io_error("publish bundle", &output, e))?;
    }
    Ok(())
}

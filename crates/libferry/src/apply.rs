//! Transactional application of a saved flat native plan.

use crate::{
    EditingBackend, Plan,
    backend::LiefBackend,
    check,
    model::{DependencyResolution, Error, FileKind, Result},
    plan::{absent_path, flat_name, io_error, protect_sources, require_flat, sha256},
    resolve,
};
use std::fs;

/// Apply recorded decisions only, stage and verify before publishing the bundle.
pub fn apply(plan: &Plan) -> Result<()> {
    plan.validate()?;
    require_flat(&plan.config)?;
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
    for file in &plan.files {
        flat_name(&file.destination)?;
        if file.kind != FileKind::Native {
            return Err(Error::new("only native files are supported yet"));
        }
        let staged = staging.path().join(&file.destination);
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
        let original = resolve::inspect(&plan.config, &staged)?;
        if original.role != file.role {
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
        // Check that the planned metadata changes agree with the recorded
        // resolution decisions (without re-resolving any input dependency).
        for import in &file.imports {
            let final_name = file
                .edits
                .imports
                .iter()
                .find(|e| e.old_name == import.name && e.kind == import.kind)
                .map_or(import.name.as_str(), |e| e.new_name.as_str());
            match &import.resolution {
                DependencyResolution::Bundled { destination }
                    if crate::plan::name_matches(&plan.config, destination, final_name)
                        && plan
                            .config
                            .policy
                            .excluded(plan.target, final_name)?
                            .is_none() => {}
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
                            import.name.rsplit('/').next().unwrap_or(&import.name),
                            final_name,
                        )
                        && !plan.files.iter().any(|f| {
                            crate::plan::name_matches(&plan.config, &f.destination, final_name)
                        }) => {}
                _ => {
                    return Err(Error::new(format!(
                        "inconsistent planned resolution of {} for {}",
                        import.name, file.destination
                    )));
                }
            }
        }
        let must_sign = plan.target.format() == crate::model::BinaryFormat::MachO
            && (file.edits != crate::model::Edits::default()
                || original.signature == crate::model::SignatureState::Absent);
        if must_sign != file.sign {
            return Err(Error::new(
                "recorded Mach-O signing decision differs from required action",
            ));
        }
        LiefBackend.edit(&staged, plan.target, &file.edits)?;
        if file.sign {
            use crate::{SigningBackend, sign::AppleSigner};
            let mut expected = LiefBackend.inspect(&staged, plan.target)?;
            AppleSigner.sign_ad_hoc(&staged)?;
            expected.signature = crate::model::SignatureState::Valid;
            if LiefBackend.inspect(&staged, plan.target)? != expected {
                return Err(Error::new(
                    "Mach-O signing changed binary metadata or signature did not verify",
                ));
            }
        }
    }
    let mut staged_config = plan.config.clone();
    staged_config.output = staging.path().to_path_buf();
    let report = check(&staged_config)?;
    if !report.success {
        return Err(Error(
            report
                .findings
                .into_iter()
                .find(|f| f.severity == crate::model::Severity::Error)
                .expect("failed check has errors"),
        ));
    }
    // Atomically fail rather than replace an empty output directory created
    // while staging. Windows directory rename also refuses existing targets.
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

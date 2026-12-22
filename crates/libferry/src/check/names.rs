//! Warnings that follow from the names of the files in a bundle.

use crate::{
    Config,
    config::{ExtraKind, RenameMode},
    model::{BinaryFormat, BinaryMetadata, Diagnostic, Error, Result, Severity, Target},
    plan::{in_dir, leaf, parent_dir, renameable, stem_len, suffixed_name},
    resolve::contextual,
};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

/// Native bundle members by destination key: destination, host path, metadata.
pub(super) type Members = BTreeMap<String, (String, PathBuf, BinaryMetadata)>;

fn warning(config: &Config, path: &Path, message: String) -> Diagnostic {
    let mut diagnostic = contextual(Error::new(message), config, path, None).0;
    diagnostic.severity = Severity::Warning;
    diagnostic
}

/// The name before renaming, if `name` is one that the rename settings produce.
/// The hash is known only by its form, because the original file is not here.
///
/// A suffix can end like a version (`-3.13`), so the renamed name does not show
/// where the added text ends. Try every place where the text can start, and let
/// the planner's naming decide.
fn original_name(config: &Config, name: &str) -> Option<String> {
    let suffix = config.rename.suffix.as_deref().unwrap_or_default();
    let suffix = config.target.destination_key(suffix);
    name.match_indices('-').find_map(|(start, _)| {
        let (before, tail) = name.split_at(start);
        let digit = |b| matches!(b, b'0'..=b'9' | b'a'..=b'f');
        let added = match config.rename.mode {
            RenameMode::None => return None,
            RenameMode::Suffix => tail.get(..suffix.len()).filter(|text| *text == suffix)?,
            RenameMode::Hash => tail.get(..17).filter(|text| text[1..].bytes().all(digit))?,
        };
        let original = format!("{before}{}", &tail[added.len()..]);
        (suffixed_name(config.target.format(), &original, added) == name).then_some(original)
    })
}

/// Whether the configuration names this file as a seed or plugin.
fn is_public(config: &Config, destination: &str) -> bool {
    let same =
        |a: &str, b: &str| config.target.destination_key(a) == config.target.destination_key(b);
    config.seeds.iter().any(|seed| match &seed.destination {
        Some(chosen) => same(chosen, destination),
        None => {
            let name = seed.path.file_name().and_then(|name| name.to_str());
            name.is_some_and(|name| same(name, leaf(destination)))
        }
    }) || config
        .extras
        .iter()
        .any(|extra| extra.kind == ExtraKind::Plugin && same(&extra.destination, destination))
}

/// Libraries that the rename settings cover, but that kept their name although
/// the renamed library is in the same folder.
pub(super) fn unrenamed_copies(config: &Config, members: &Members) -> Result<Vec<Diagnostic>> {
    let mut copies = BTreeMap::<_, Vec<_>>::new();
    for (key, (renamed, _, _)) in members {
        if let Some(original) = original_name(config, leaf(key)) {
            let original = in_dir(parent_dir(key), &original);
            if let Some((destination, path, metadata)) = members.get(&original)
                && renameable(config, metadata, leaf(destination))?
                && !is_public(config, destination)
            {
                copies.entry(path).or_default().push(leaf(renamed));
            }
        }
    }
    Ok(copies
        .into_iter()
        .map(|(path, renamed)| {
            let message = format!(
                "unrenamed copy left beside {}; remove it, or keep its name with --keep or rename.keep if it belongs here",
                renamed.join(", ")
            );
            warning(config, path, message)
        })
        .collect())
}

/// Name without version, and version, as the target's naming rules place them.
/// Windows has no such rule: `msvcp140_1.dll` and `msvcp140_2.dll` are different
/// libraries.
fn library_version(target: Target, name: &str) -> Option<(String, Vec<String>)> {
    let (stem, rest) = name.split_at(stem_len(target.format(), name));
    let version = match target.format() {
        BinaryFormat::Elf => rest.strip_prefix(".so.")?,
        BinaryFormat::MachO => rest.strip_suffix(".dylib")?.strip_prefix('.')?,
        BinaryFormat::Pe => return None,
    };
    let version: Vec<_> = version.split('.').map(str::to_owned).collect();
    version
        .iter()
        .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        .then(|| (stem.to_owned(), version))
}

/// Libraries that are present in versions that differ. A shorter version, such
/// as 1 beside 1.2, is an alias of the longer one. `libraries` holds destinations
/// and the paths to report.
pub(crate) fn repeated_versions<'a>(
    config: &Config,
    libraries: impl Iterator<Item = (&'a str, &'a Path)>,
) -> Vec<Diagnostic> {
    let mut groups = BTreeMap::<String, BTreeMap<_, _>>::new();
    for (destination, path) in libraries {
        let key = config.target.destination_key(destination);
        let name = original_name(config, leaf(&key)).unwrap_or_else(|| leaf(&key).to_owned());
        if let Some((stem, version)) = library_version(config.target, &name) {
            groups
                .entry(stem)
                .or_default()
                .insert(key, (version, destination, path));
        }
    }
    let mut warnings = Vec::new();
    for files in groups.values() {
        let differing: Vec<_> = files
            .values()
            .filter(|(a, _, _)| {
                files
                    .values()
                    .any(|(b, _, _)| !a.starts_with(b) && !b.starts_with(a))
            })
            .collect();
        if let Some((_, _, path)) = differing.first() {
            let names: Vec<_> = differing.iter().map(|(_, name, _)| *name).collect();
            let message = format!(
                "more than one version of a library: {}; keep the one that is needed, or make sure that they can be loaded together",
                names.join(", ")
            );
            warnings.push(warning(config, path, message));
        }
    }
    warnings
}

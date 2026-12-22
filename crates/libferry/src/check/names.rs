//! Warnings that follow from the names of the files in a bundle.

use crate::{
    Config,
    config::{ExtraKind, RenameMode},
    model::{BinaryMetadata, Diagnostic, Error, Result, Severity},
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
fn original_name(config: &Config, name: &str) -> Option<String> {
    let format = config.target.format();
    let (stem, rest) = name.split_at(stem_len(format, name));
    let original = match config.rename.mode {
        RenameMode::None => return None,
        RenameMode::Suffix => {
            let suffix = config.rename.suffix.as_deref()?;
            stem.strip_suffix(&config.target.destination_key(suffix))?
        }
        RenameMode::Hash => {
            let (original, hash) = stem.rsplit_once('-')?;
            let digit = |b| matches!(b, b'0'..=b'9' | b'a'..=b'f');
            (hash.len() == 16 && hash.bytes().all(digit)).then_some(original)?
        }
    };
    let added = &stem[original.len()..];
    let original = format!("{original}{rest}");
    (suffixed_name(format, &original, added) == name).then_some(original)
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

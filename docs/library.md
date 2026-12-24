# Rust library

Run `cargo add libferry` to add the newest version from
[crates.io](https://crates.io/crates/libferry). To use unreleased changes, add it from a
checkout as a path dependency:

```toml
[dependencies]
libferry = { path = "/path/to/libferry/crates/libferry" }
```

The build downloads a precompiled copy of LIEF, see
[contributing](../CONTRIBUTING.md#build). `cargo doc --open` shows the API reference.

The library provides `plan(&Config)`, `apply(&Plan)` and `check(&Config)`. It does the
discovery, editing, policy and verification work; the command-line tool only turns
arguments into a `Config`. The API may still change.

```rust
use libferry::config::{ConfigPatch, Preset, RenameMode, RenamePatch, Seed};
use libferry::{CheckReport, Config, Plan, Result, Target, apply, check, plan};
use std::path::{Path, PathBuf};

fn stage(library: PathBuf, sdk: PathBuf, output: PathBuf, folder: &Path) -> Result<Plan> {
    let settings = ConfigPatch {
        target: Some(Target::LinuxX64),
        output: Some(output),
        seeds: Some(vec![Seed::new(library)]),
        search_roots: Some(vec![sdk]),
        rename: Some(RenamePatch {
            mode: Some(RenameMode::Hash),
            ..Default::default()
        }),
        ..Default::default()
    };
    let config = Config::merge(&Preset::flat()?, None, settings, folder)?;
    let saved = plan(&config)?;
    apply(&saved)?;
    Ok(saved)
}

fn verify_existing(config: &Config, moved: PathBuf) -> Result<CheckReport> {
    let mut existing = config.clone();
    existing.output = moved;
    check(&existing)
}
```

`folder` must be an absolute path. Relative paths in the settings start there. To read a
[config file](configuration.md), pass the result of `ConfigPatch::from_toml` as the second
argument of `Config::merge`.

`check` returns `Ok` even when it finds problems, so call `CheckReport::success()` and
read its findings.

All calls block until the files are written. In async code, run them on a thread for
blocking work.

## Building the settings

- Write a `ConfigPatch`, `RenamePatch`, `LayoutPatch` or `PolicyPatch` with the fields
  you need and `..Default::default()`. New settings add fields to them.
- `Seed::new`, `Extra::new` and `PathMapping::new` take the required values. Set the
  optional fields of a seed afterwards.
- `Config::merge` makes a `Config`, and `plan` or `Plan::from_json` a `Plan`. You can
  change their fields; `plan`, `apply` and `check` validate them again.

Most types are marked `#[non_exhaustive]`, so matches on their enums need a `_` arm.
`FileKind` and `Severity` do not.

## Errors

`Error::kind` returns an `ErrorKind`:

| Kind | Meaning |
|---|---|
| `InvalidConfig` | Bad settings, preset or target name, or settings that do not fit the inputs |
| `InvalidPlan` | A damaged, inconsistent or outdated plan. Plan again |
| `InvalidOutput` | The output or plan file exists, overlaps the inputs or cannot be used |
| `UnsupportedInput` | A damaged file, one for another target, or an unsupported feature |
| `MissingDependency` | A required library was not found |
| `Conflict` | Two files compete for one library name or destination |
| `PolicyViolation` | A system library would be bundled, or a newer glibc is needed |
| `ChangedInput` | An input changed or disappeared during or after planning (see below) |
| `UnsupportedEdit` | A file cannot be edited or signed as needed |
| `ConsentRequired` | A signature would be lost, and the settings do not allow it |
| `VerificationFailed` | The finished bundle did not pass its check |
| `Io` | Reading or writing failed |
| `Other` | Anything else |

A library that disappears before `plan` looks for it is a `MissingDependency`, because
`plan` cannot know that it was there. A seed or data file that is missing from the start
is `Io`.

`Error::io_kind` returns the `std::io::ErrorKind` if an I/O error was the cause, and
`source` returns the error itself. The message already includes its text.
`Error::diagnostic` has the message, target, file, dependency and searched paths.

## Saved plans

`Plan::to_json`, `Plan::from_json` and `Plan::save` use the same format as the
command line. `save` never overwrites a file.

A plan (schema version 1) records:

- the schema and policy data versions, target, output folder and effective
  settings;
- for each file: absolute source path, SHA-256, destination, kind and role,
  each import and how it was resolved (bundled, system, or a missing optional
  "weak" import), the edits, the Windows editing method and fallback reason, and
  whether it will be signed;
- warnings found while planning.

Review it before applying. `apply` refuses stale sources, invalid edits and plans
made with a different policy data version (plan again in that case).

A plan names the files to read and the folder to create, and holds the consent to remove
signatures. If your application accepts plans from others, compare these with what it
allows before calling `apply`. The checksums only show that the sources match the plan.

### Plans of other versions

Newer versions read plans of older ones if the schema and policy data versions are the
same. That is so for every release from v0.1.0 on. They all use schema version 1 and
policy data version 4.

Older versions read plans of newer ones, unless the plan has something they do not know.
So far these are the `win-arm64` target, which v0.1.0 does not know, and the setting
`omit_executable_search_path`, which v0.1.0 and v0.2.0 do not know. The setting is only
saved when it is on.

If a version refuses a plan, plan again with that version. Do not edit the plan.

# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.4.0] - 2026-12-23

### Added

- `Error::kind` tells failures apart, such as invalid settings, a missing dependency, a
  changed input, an unsupported edit or an I/O error. `Error::io_kind` gives the kind of
  the I/O error, and `source` the error itself.
- `Seed::new`, `Extra::new` and `PathMapping::new`.
- `Hash` for `Target` and the other small enums.
- License files, a README and package details for both crates.

### Fixed

- `Plan::save` accepts a file name without a folder, such as `plan.json`.
- `plan` reports an error instead of panicking if an input is replaced while planning.
- The error for a file that cannot be read says why, for example "Permission denied",
  instead of "cannot parse ELF binary".
- The error for a library that is a symbolic link to a missing file says so and names
  the link.
- The error for an output or plan path that ends in `..` no longer blames the encoding
  of the file name.

### Breaking for Rust users

The command line options and the saved plan format are unchanged.

- The modules `backend` and `sign` are private, and so are `BinaryMetadata`, `Import`,
  `SignatureState` and `Plan::new`. Use `plan`, `apply` and `check`.
- `SchemaVersion` and `SCHEMA_VERSION` are gone. Configs have a `ConfigVersion` and plans
  a `PlanVersion`. `Preset` no longer shows its version.
- `Error` has no public field and no serde support. Use `Error::diagnostic` or
  `Error::into_diagnostic`. `Diagnostic` can be printed and serialized.
- Most public types are `#[non_exhaustive]`. Use the new constructors instead of struct
  literals, and add a `_` arm when you match an enum. Patterns for the variants of
  `DependencyResolution` also need `..`. `ConfigPatch`, `RenamePatch`,
  `LayoutPatch` and `PolicyPatch` can still be written with `..Default::default()`.
  `FileKind` and `Severity` can still be matched without a `_` arm.

## [0.3.0] - 2026-12-22

### Added

- `--omit-executable-search-path`, or `omit_executable_search_path` in the config
  file, leaves programs without a library search path (`RUNPATH` on Linux,
  `LC_RPATH` on macOS). Use it when programs are copied away from their libraries,
  and supply the library folder when starting them. On macOS, programs whose
  libraries are not in or below their own folder also need
  `macho_identity_style = "rpath"`. The default is unchanged.

## [0.2.0] - 2026-12-22

### Added

- `win-arm64` as a target and as a system to run libferry on. ARM64X files
  are copied but not edited.
- `check` warns about an unrenamed library left beside its renamed copy. It takes
  `--rename`, `--suffix` and `--keep` for this, or the config file.
- `check` and `plan` warn when a Linux or macOS bundle holds two versions of one
  library.

### Fixed

- `win-x64` refuses ARM64EC files, which do not run on x64 Windows.
- Windows files with an unreadable load configuration are copied but no longer
  edited, because libferry cannot tell whether they are ARM64EC or ARM64X files.

## [0.1.0] - 2026-12-22

First release.

### Added

- Rust library and `libferry` command-line tool with `plan`, `apply` and `check`.
- ELF (glibc), PE and Mach-O bundling for `linux-x64`, `linux-arm64`,
  `osx-x64`, `osx-arm64` and `win-x64`, from any of these systems.
- Deterministic JSON plans with source checksums; apply refuses changed sources
  and existing outputs.
- Standalone check of a moved bundle, with optional JSON output.
- Optional suffix or content-hash renaming with keep patterns.
- Built-in `flat`, `nuget`, `jni`, `macos-app` and `appdir` presets, plus TOML
  config and custom preset files.
- Extra data files, data folders and native plugins.
- Versioned system library policies.
- Guides with diagrams, a troubleshooting page and a logo.
- Verification of every edited file, including the targets of re-exported Mach-O
  symbols.
- Ad-hoc signing of Mach-O files, and explicit consent before a signature is
  removed or replaced.

[Unreleased]: https://github.com/MaxRev-Dev/libferry/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/MaxRev-Dev/libferry/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/MaxRev-Dev/libferry/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/MaxRev-Dev/libferry/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/MaxRev-Dev/libferry/releases/tag/v0.1.0

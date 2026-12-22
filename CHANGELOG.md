# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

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

[Unreleased]: https://github.com/MaxRev-Dev/libferry/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/MaxRev-Dev/libferry/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/MaxRev-Dev/libferry/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/MaxRev-Dev/libferry/releases/tag/v0.1.0

# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- Rust library and `libferry` command-line tool with `plan`, `apply` and `check`.
- ELF (glibc), PE and Mach-O bundling for `linux-x64`, `linux-arm64`,
  `osx-x64`, `osx-arm64` and `win-x64`, from any of these systems.
- `win-arm64` as a target and as a system to run libferry on. It has not been run
  on real Windows ARM hardware yet. ARM64X files are copied but not edited.
- Deterministic JSON plans with source checksums; apply refuses changed sources
  and existing outputs.
- Standalone check of a moved bundle, with optional JSON output.
- Optional suffix or content-hash renaming with keep patterns.
- Built-in `flat`, `nuget`, `jni`, `macos-app` and `appdir` presets, plus TOML
  config and custom preset files.
- Extra data files, data folders and native plugins.
- Versioned system library policies.
- Verification of every edited file, including the targets of re-exported Mach-O
  symbols.
- Ad-hoc signing of Mach-O files, and explicit consent before a signature is
  removed or replaced.

### Fixed

- `win-x64` refuses ARM64EC files, which do not run on x64 Windows.

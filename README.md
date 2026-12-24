<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg">
    <img src="docs/assets/logo-light.svg" alt="libferry" width="360">
  </picture>
</h1>

[![CI](https://github.com/MaxRev-Dev/libferry/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/MaxRev-Dev/libferry/actions/workflows/ci.yml?query=branch%3Amain)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)
[![Rust 1.100.1](https://img.shields.io/badge/rust-1.100.1-orange)](Cargo.toml)
[![Targets](https://img.shields.io/badge/targets-linux--x64%20%7C%20linux--arm64%20%7C%20osx--x64%20%7C%20osx--arm64%20%7C%20win--x64%20%7C%20win--arm64-lightgrey)](#targets-and-presets)

libferry copies a native program or library, together with the shared libraries
it needs, into one folder that you can move elsewhere. That set of files is
called a bundle. libferry is both a Rust library and a command-line tool, and it
handles Linux (ELF), Windows (PE) and macOS (Mach-O) binaries.

## Why

Shipping native code inside a package (NuGet, jar, app bundle) usually takes a
different script for each operating system. libferry does the same three steps
everywhere:

1. `plan` reads the binaries and writes down what it would copy and change.
2. `apply` carries out that plan in a new folder.
3. `check` verifies a finished folder.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/workflow-dark.svg">
  <img src="docs/assets/workflow-light.svg" alt="Flow chart. Plan: read each binary, skip system libraries, find the rest, repeat for each library found, then save plan.json. Apply: copy the sources, update references, sign on macOS, check it all and move the bundle into place. Check: read every file, check the layout, follow references and report.">
</picture>

[How it works](docs/how-it-works.md) explains each step.

It never runs the input binaries and never edits your source files. It can also
rename bundled libraries so they do not clash with libraries that the host
process has already loaded.

## Install

Download the archive for your system from the
[latest release](https://github.com/MaxRev-Dev/libferry/releases/latest) and
unpack it. It holds one program, `libferry`, and the license files. The Linux
builds need glibc 2.34 or later (Ubuntu 22.04, Debian 12).

Each archive comes with a SHA-256 file. You can also confirm that it was built by
this repository with the [GitHub CLI](https://cli.github.com/):

```sh
gh attestation verify libferry-linux-x64.tar.gz --repo MaxRev-Dev/libferry
```

The programs are not signed by a registered developer. If macOS blocks one that
you downloaded with a browser, run `xattr -d com.apple.quarantine libferry`.

To build from source instead, install Rust with [rustup](https://rustup.rs/) and
run this in a checkout. The Rust version pinned in `rust-toolchain.toml` is
selected for you.

```sh
cargo install --locked --path crates/libferry-cli
```

Without a checkout, `cargo install --locked libferry-cli` installs the newest version
from [crates.io](https://crates.io/crates/libferry-cli).

The build downloads a precompiled copy of
[LIEF](https://github.com/lief-project/LIEF), the library that reads and edits
binaries.

## 30-second example

Run from the checkout. It uses small test binaries stored in the repository, so
it works on any supported system.

```sh
FIXTURE="$PWD/crates/libferry/tests/fixtures/binaries/linux-arm64"
WORK="$(mktemp -d)"
libferry plan --target linux-arm64 --seed "$FIXTURE/liba.so" \
  --search-root "$FIXTURE" --rename suffix --suffix=-vendor \
  --output "$WORK/bundle" --plan-file "$WORK/plan.json"
libferry apply --plan-file "$WORK/plan.json"
mv "$WORK/bundle" "$WORK/relocated"
libferry check --target linux-arm64 --suffix=-vendor --output "$WORK/relocated"
```

A seed is a file you want in the bundle. A search root is a folder where
libferry looks for the libraries the seed needs. Read `plan.json` before you
apply it.

The result, with the two libraries renamed and `liba.so` updated to load them:

```text
Bundle check passed: .../relocated

relocated
├── liba.so
├── libb-vendor.so.1
└── libc-fixture-vendor.so.1
```

## Targets and presets

Any supported system can build a bundle for any of these targets. The names are
.NET runtime identifiers (RIDs).

| Format | Targets | Notes |
|---|---|---|
| ELF | `linux-x64`, `linux-arm64` | glibc only, default minimum version 2.35 |
| Mach-O | `osx-x64`, `osx-arm64` | macOS |
| PE | `win-x64`, `win-arm64` | Windows 10 or later |

`win-arm64` is tested on Windows ARM with small sample DLLs only. See
[limits](docs/limits.md#windows-pe).

A preset decides where files go inside the bundle.

| Preset | Layout | Renaming by default |
|---|---|---|
| `flat` (default) | All files at the top | none |
| `nuget` | `runtimes/RID/native` | none |
| `jni` | `natives/RID` | hash |
| `macos-app` (macOS only) | `Contents/MacOS`, `Frameworks`, `PlugIns`, `Resources` | none |
| `appdir` (Linux only) | `usr/bin`, `usr/lib`, `usr/share` | none |

## Documentation

- [How it works](docs/how-it-works.md), with diagrams
- [Command line](docs/cli.md)
- [Configuration files and presets](docs/configuration.md)
- [Using the Rust library](docs/library.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Limits](docs/limits.md)
- [System library policies](docs/policies.md)
- [Example: gdal.netcore](docs/integrations/gdal-netcore.md)
- [Roadmap](docs/roadmap.md), [changelog](CHANGELOG.md), [contributing](CONTRIBUTING.md)

## Main limits

- Only ELF, PE and Mach-O files are processed. Linux means glibc, not musl.
- Libraries that a program loads by a name built at run time cannot be found.
  List them as seeds or plugins.
- On Windows, all native files must sit in one folder.
- Editing a signed file removes or replaces its signature, and needs your
  consent. libferry does not do Developer ID or Authenticode signing, or
  notarization.
- libferry makes folders, not `.nupkg`, `.jar` or AppImage files.

See [limits](docs/limits.md) for the details.

## License

MIT OR Apache-2.0, at your choice. See [LICENSE-MIT](LICENSE-MIT),
[LICENSE-APACHE](LICENSE-APACHE) and
[third-party notices](THIRD-PARTY-NOTICES.md).

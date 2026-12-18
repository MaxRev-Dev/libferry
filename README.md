# libferry

libferry stages a relocatable native library or executable dependency closure.
Use it as a Rust library or CLI for bindings (NuGet, JNI/Maven, etc.) and
applications. It reads binary metadata without executing inputs, resolves
against explicit target roots, and can rename internal libraries to avoid
in-process collisions. It verifies rewritten binaries and ad-hoc signs Mach-O
on every supported host.

## Install

Install Rust via [rustup](https://rustup.rs/); the pinned toolchain in
`rust-toolchain.toml` is selected automatically. From this source checkout:

```sh
cargo install --locked --path crates/libferry-cli
```

LIEF's build downloads its precompiled static library; libferry
does **not** require a native loader or signing tool for staging. The CLI
itself still links host runtime libraries.

Release archives are named `libferry-RID.tar.gz`, with separate SHA-256 checksums and license notices.

## 30-second example

From the checkout, using a committed trusted fixture:

```sh
FIXTURE="$PWD/crates/libferry/tests/fixtures/binaries/linux-arm64"
WORK="$(mktemp -d)"
libferry plan --target linux-arm64 --seed "$FIXTURE/liba.so" \
  --search-root "$FIXTURE" --rename suffix --suffix=-vendor \
  --output "$WORK/bundle" --plan-file "$WORK/plan.json"
libferry apply --plan-file "$WORK/plan.json"
mv "$WORK/bundle" "$WORK/relocated"
libferry check --target linux-arm64 --output "$WORK/relocated"
```

Inspect the JSON plan before applying. Apply refuses changed sources and
existing outputs; check works on a moved bundle without the plan or input
roots. Sources are never edited.

## Targets and presets

Each supported host can stage any of these targets:

| Format | Runtime identifiers | ABI |
|---|---|---|
| ELF | `linux-x64`, `linux-arm64` | glibc (default minimum 2.35) |
| Mach-O | `osx-x64`, `osx-arm64` | macOS |
| PE | `win-x64` | Windows 10+ x64 |

| Preset | Layout | Rename default |
|---|---|---|
| `flat` | All native files at root | none |
| `nuget` | `runtimes/RID/native` | none |
| `jni` | `natives/RID` | hash |
| `macos-app` | `Contents/MacOS`, Frameworks, PlugIns, Resources | none |
| `appdir` | `usr/bin`, `usr/lib`, `usr/share` | none |

Choose a preset with `--preset NAME` on plan and check, or supply a custom
TOML preset. Explicit extra mappings support native plugins and data files.
The app presets support only their corresponding OS; all other presets
support the five RIDs.

The Rust crate exposes `plan(&Config)`, `apply(&Plan)` and `check(&Config)`,
with typed errors and structured reports. See [usage](docs/usage.md) for
library integration, config examples, and validation, and
[policies](docs/policies.md) for system-library assumptions.

## Limits

Only native ELF, PE and Mach-O are supported. Fat Mach-O inputs become a
single selected architecture. PE native files must share one loading
directory; signed PE edits require explicit signature-loss consent.
Names assembled dynamically via runtime loader calls require explicit seeds.
Unsupported loader contexts or edits fail rather than guess. libferry does
not build nupkg/jar/AppImage archives, notarize, perform Developer-ID or
Authenticode signing, or seal an entire .app.

Licensed MIT OR Apache-2.0; see [MIT](LICENSE-MIT),
[Apache-2.0](LICENSE-APACHE) and [third-party notices](THIRD-PARTY-NOTICES.md).

Data extras may specify a non-empty source directory. Its regular files are recursively copied under the relative destination; symlinks are skipped. Plugin extras must be individual files.

Replacing a Mach-O signature with an ad-hoc signature requires `allow_macho_signature_loss = true` in the config or `--allow-macho-signature-loss` on `plan` if the original signature is non-ad-hoc or contains entitlements.

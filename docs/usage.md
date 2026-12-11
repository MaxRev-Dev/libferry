# Building and testing libferry

The workspace uses Rust 1.100.1, pinned in `rust-toolchain.toml`. On a macOS host
using Homebrew rustup, add the toolchain to the current shell's PATH if necessary:

```sh
export PATH="/opt/homebrew/opt/rustup/bin:$PATH"
```

If the installed `stable` toolchain reports exactly Rust 1.100.1 (check
`rustc +stable --version`) but rustup does not have the numeric toolchain
name, run `export RUSTUP_TOOLCHAIN=stable` first to use the existing
installation without downloading another copy.

```sh
cargo --version
cargo build --workspace --locked
cargo test --workspace --locked
```

LIEF 1.0.0 is built with lief-build's ordinary precompiled static-library
download. A developer who already has a matching precompiled LIEF installation
can set `LIEF_RUST_PRECOMPILED` to its local directory instead. The CLI still
depends on host runtime libraries; it is not a fully static executable.

The initial cold workspace build (including dependency download) on
aarch64-apple-darwin with Rust 1.100.1 took 110.74 seconds and successfully
downloaded LIEF 1.0.0's prebuilt static library without a local override.
That measurement includes apple-codesign's default notarization features,
subsequently disabled because notarization is out of scope for v1.

## Local Linux arm64 tests from macOS

With Docker available, run the workspace tests on Linux arm64:

```sh
docker run --rm --platform linux/arm64 -v "$PWD:/work" -w /work \
  -e CARGO_TARGET_DIR=/tmp/libferry-target rust:1-bookworm \
  cargo test --workspace --locked
```

Matching native Linux, macOS and Windows load tests run in the CI matrix.
Use only trusted fixtures and the pinned GDAL package for runtime loading. To regenerate the
fixtures on macOS, use Zig 0.15.2 and lipo:

```sh
crates/libferry/tests/fixtures/build.sh
```

## Cross-target flat bundles

The CLI supports the five canonical RIDs on each supported host. No target
loader, `otool`, `dumpbin`, or native signing tool is used by plan, apply, or
check. For example, a Linux or macOS host can stage a Windows DLL:

```sh
libferry plan --target win-x64 --seed "$SDK/gdal.dll" \
  --search-root "$SDK" --redist-root "$VC_REDIST" \
  --rename suffix --suffix=-test --output "$WORK/win" \
  --plan-file "$WORK/win.json"
libferry apply --plan-file "$WORK/win.json"
libferry check --target win-x64 --output "$WORK/win"
```

Use explicit target library directories; VC redistributables are not system
DLLs, and explicit redist roots take priority for them. An already bundled
VC DLL in an explicit search root can also satisfy a dependency. Windows DLL
names are compared case-insensitively and must share a flat directory. VC and
signed DLLs are kept from automatic renaming. A signed file is unchanged by
default; any necessary modification requires `--allow-pe-signature-loss`
(or the corresponding TOML setting), which records consent in the plan and
removes the certificate table. libferry does not Authenticode re-sign.

For Mach-O, a fat input is reduced to the requested thin architecture. Set
`executable_context` in TOML if a library-only seed has
`@executable_path` references; map absolute target paths with
`path_mappings`. Search roots supplement the explicit LC_RPATH chain.
The default flat bundle uses `@loader_path/<filename>` for install IDs and
bundled imports, removing obsolete LC_RPATHs. The configurable `rpath`
identity style instead uses `@rpath/<filename>` and `@loader_path` LC_RPATH.
Missing weak imports are warnings. Modified or unsigned images receive an
ad-hoc signature using apple-codesign; existing valid unchanged signatures
are retained. Verification checks the embedded CodeDirectory and code-slot
integrity, not Developer ID trust, notarization, or app-bundle seals.

### Supported edit limits

- Fitting PE import and delay-import names and export DLL identities are
  patched in place. For longer names, append a single small read-only
  initialized-data `.dllname` section containing deduplicated NUL-terminated
  strings, repointing only the corresponding descriptor name RVAs. If no
  section header fits or an overlay would be displaced, use zero padding in
  existing read-only initialized-data sections without moving their contents.
  LIEF rebuilding is the last resort for longer normal import/export names
  when neither direct placement is possible. Recompute the PE checksum and
  record the chosen per-file path in the plan (`in_place`, `appended_section`,
  `section_padding`, or `lief_rebuild`). Re-parse and verify imports, IAT
  addresses, export identity, symbols, target architecture and checksum.
  Regenerate saved PE plans from before this name-placement change.
- A longer delay-import name is supported by either direct placement, but
  not by LIEF rebuilding; if neither placement fits, refuse at planning.
  Bound PE tables and old-style VA/bound delay imports are unsupported for
  editing. PE import/export names to edit must use ASCII. Managed PE
  images and path-based DLL imports are unsupported in v1.
- Mach-O load-command/header capacity is finite. An unsigned image needs
  space for the signature load command. Use appropriately padded input
  binaries (the test generator uses `-headerpad`). If an edit cannot be
  represented, signed, or verified, the transaction fails and no bundle
  is published. No universal output; select one RID per bundle.
- Dynamic loader calls that construct names at runtime are not discovered.
  Keep those public names and supply entry seeds explicitly.

### Validation on real GDAL packages

```sh
cargo test -p libferry --locked --test pe --test macho --test gdal -- --nocapture
```

The GDAL tests read the five optional cached NuGet runtime directories at
version 3.13.3.580 and never write into them. The Windows package observed
locally omitted `VCOMP140.DLL`: with no redist root, planning correctly
reported a required missing import. To validate its complete closure,
provide the corresponding trusted Microsoft x64 Visual C++ redistributable
DLL in a separate directory and set `LIBFERRY_TEST_REDIST_ROOT` for the test
(or `--redist-root` for the CLI). Without it the test explicitly reports
the incomplete fixture and verifies the refusal. The Windows CI job obtains
the missing runtime from the installed Visual Studio redist tree, obtains
the pinned GDAL package, and loads the staged GDAL DLL. Other native jobs
load the tiny committed fixtures for the matching architecture.

Local Linux/arm64 Docker and macOS/arm64 verification used the real cached
GDAL 3.13.3.580 inputs. The Linux-produced and native-produced macOS
bundles each contain 70 arm64 dylibs (69 renamed with `-test`); all 70
passed native `codesign -v`, and loading `libgdal.39.dylib` with Python
`ctypes` from a different working directory returned `3.13.3` from
`GDALVersionInfo(b"RELEASE_NAME")`. The original Linux-produced Windows bundle
contained 59 DLLs (53 renamed, 54 LIEF rebuilds, 5 unchanged including
signed redistributable/ODBC DLLs). A separate shorter-name real Windows
bundle contained 59 DLLs (1 renamed, 5 in-place edits, 54 unchanged).
Both passed standalone check. The subsequent PE name-placement correction
revalidated the real 59-DLL closure with suffix `-maxrev` and no rebuilds
(see below). Native Windows loading and every hosted CI matrix leg
remain required **before release**;
these have not yet been run locally or published to GitHub.

The Linux/arm64 container also staged the 69-library renamed Linux/arm64
GDAL closure, checked it, and loaded it with Python ctypes from `/`,
returning `3.13.3`. The complete macOS-host cached-package suffix run measured:

| RID | Bundled | Renamed | PE in-place | PE appended | PE padding | PE rebuild | Mach-O signed |
|---|---:|---:|---:|---:|---:|---:|---:|
| linux-x64 | 69 | 68 | — | — | — | — | — |
| linux-arm64 | 69 | 68 | — | — | — | — | — |
| osx-x64 | 74 | 73 | — | — | — | — | 74 |
| osx-arm64 | 70 | 69 | — | — | — | — | 70 |
| win-x64 | 59 | 53 | 0 | 54 | 0 | 0 | — |

For the corrected Windows run (`-maxrev`), total input bytes were
101,898,688 and output bytes 101,926,848 (+28,160 bytes, about 0.028%).
53 files grew by 512 bytes and only `gdal.dll` grew by 1,024 bytes
(664 bytes of distinct name strings, aligned to 1,024). The earlier
`-test` rebuild run grew by 3,570,176 bytes, including 111,616 bytes
for `gdal.dll`. The new 59-file bundle passed plan/apply/check, LIEF
fresh-parsing verification and independent LLVM objdump checks of every
normal import name against the saved plan. The five unchanged signed
files also matched their original SHA-256 digests.

No 3.13.3.653-or-later Windows package existed in the local NuGet cache.
Instead, the actual gdal.netcore C# `PeImportRenamer.cs` was executed
read-only against separate copies of the same 3.13.3.580 inputs using
the exact saved rename decisions. All 59 Rust outputs from both macOS and Linux/arm64 Docker were
**byte-for-byte identical** to the C# outputs, including every section
table; the new
`.dllname` raw sizes for `gdal.dll`, `arrow-maxrev.dll` and
`libcurl-maxrev.dll` were 1,024, 512 and 512 bytes respectively.
The focused fixtures separately prove the fitting, no-header-room padding,
overlay-preservation and last-resort rebuild paths.

The real Windows suffix bundle preserved the five original certificate
tables (signed VC/ODBC DLLs) without changing their bytes. A separate test
of the cached signed `vcruntime140.dll` verified an unchanged copy, refusal
without consent, and explicitly consented in-place identity edit with the
certificate table removed and original cache bytes unchanged. For the
local Windows closure the single absent OpenMP runtime came from the
[official Microsoft VC 2022 x64 redist](https://aka.ms/vs/17/release/vc_redist.x64.exe) 14.44.35211 (the extracted
`vcomp140.dll` SHA-256 was
`55aba23cdcd6484fbb06f4155b8ca75adfce7a881f10afd0c49457165e677164`).
The redist binary is not tracked in this repository or distributed with its fixtures.

### Validation of package and application presets (US4)

Use `--preset nuget` (or `jni`, `macos-app`, `appdir`) on both plan and
standalone check. `--preset` also accepts a path to a custom schema-v1 TOML
preset. A separate `--config` file overrides defaults and supplies explicit
resources and plugins. Extra destinations are relative to the **bundle root**,
not interpolated or relative to the preset's data/plugin directory. Provide
the same extra mappings to check so it can distinguish resources from native
members without reading original source files. For example, with an existing
source SDK, a separate work directory, and a NuGet extra config:

```toml
schema_version = 1
[[extras]]
source = "/absolute/sdk/maxrev.gdal.core.libshared/proj.db"
kind = "data"
destination = "runtimes/linux-arm64/native/maxrev.gdal.core.libshared/proj.db"
```

```sh
libferry plan --target linux-arm64 --preset nuget --config "$WORK/extras.toml" \
  --seed "$SDK/libgdal.so.39" --search-root "$SDK" \
  --rename suffix --suffix=-maxrev --keep 'libgomp.so.*' \
  --output "$WORK/nuget" --plan-file "$WORK/nuget.json"
libferry apply --plan-file "$WORK/nuget.json"
mv "$WORK/nuget" "$WORK/nuget-moved"
libferry check --target linux-arm64 --preset nuget --config "$WORK/extras.toml" \
  --output "$WORK/nuget-moved"
```

For the custom example, save these literal directories in `custom.toml`:

```toml
schema_version = 1
[rename]
mode = "hash"
[targets.linux-arm64.layout]
library_dir = "package/lib"
executable_dir = "package/bin"
plugin_dir = "package/plugins"
data_dir = "package/share"
[targets.linux-arm64.policy]
ids = ["linux-gnu"]
```

```sh
libferry plan --target linux-arm64 --preset "$WORK/custom.toml" \
  --seed "$FIXTURE/liba.so" --search-root "$FIXTURE" \
  --output "$WORK/custom" --plan-file "$WORK/custom.json"
libferry apply --plan-file "$WORK/custom.json"
mv "$WORK/custom" "$WORK/custom-moved"
libferry check --target linux-arm64 --preset "$WORK/custom.toml" \
  --output "$WORK/custom-moved"
```

Add a `--config` with a `kind = "plugin"` extra to discover an otherwise
unreferenced native plugin and its dependencies; data extras are copied
unchanged.

Local validation used the cached GDAL **3.13.3.580** native libraries, seeding
the GDAL entry and the four C# wrappers, preserving their names and using
`-maxrev` for other libraries (with libgomp kept on Linux). Each output was
moved before a standalone check and native load:

| Preset / target | Staged native / data files | Result after relocation |
|---|---:|---|
| NuGet linux-arm64 | 73 / 1 (67 suffixed) | Check passed; Docker `GDALVersionInfo("RELEASE_NAME")` returned 3.13.3 |
| NuGet osx-arm64 | 75 / 1 (70 suffixed; 75 signed) | Check passed; native `GDALVersionInfo("RELEASE_NAME")` returned 3.13.3 |
| macos-app osx-arm64 | 4 / 1 | `Contents/MacOS/fixture` ran; Frameworks closure, Info.plist bytes and individual signatures verified |
| appdir linux-arm64 | 4 / 1 | `usr/bin/fixture` and explicit AppRun ran in Docker; AppRun bytes unchanged |
| JNI osx-arm64 | 3 / 0 | Extracted `natives/osx-arm64/liba.dylib` loaded and `fixture_a()` returned 42; internal dylibs content-hash renamed |
| Custom linux-arm64 | 3 / 1 | Plugin in `package/plugins`, dependency in `package/lib`, exact data in `package/share`; Docker `fixture_a()` returned 42 |

Both NuGet outputs retained the actual nested
`runtimes/RID/native/maxrev.gdal.core.libshared/proj.db` bytes;
`cmp` succeeded and both SHA-256 digests were
`757fb871cfd6192c3e246967e179873f8372f89fcd6cacc2878c895e86d1a194`.
The `.app` smoke executed directly from the moved bundle; native codesign
verified the four individual Mach-O files outside the app resource-seal
context. App-wide resource sealing is explicitly out of scope for v1
(the native executable verifier inside a .app with Info.plist expects that
seal); libferry signs and verifies each Mach-O, not the enclosing app.
No nupkg, jar or AppImage archive is produced by libferry.

Final local Phase 6 gates: fmt and clippy (warnings denied) passed and all
62 workspace test cases reported success on macOS arm64 and Linux arm64
Docker (conditional cache/platform skips still apply). The Docker run
used `cargo test --workspace --locked -j1` to avoid the memory limit during
parallel LIEF linking; the actual cached Linux GDAL load was tested
separately as above. Native Windows and the hosted five-job CI matrix
remain pre-release gates.

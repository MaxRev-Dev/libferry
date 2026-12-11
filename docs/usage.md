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
  patched in place and the PE checksum is recomputed. Longer normal import
  or export names use LIEF's supported rebuild path, which can add sections
  and enlarge the file. The planned backend is recorded per file; the
  staged file is re-parsed and imports, IAT addresses, export identity,
  symbols, target architecture and checksum are verified.
- Longer delay-import names are not supported by LIEF's rebuild API; refuse
  at planning rather than leave a stale import. Bound PE tables and
  old-style VA/bound delay imports are unsupported for editing. PE import
  and export names to edit must use ASCII. Managed PE images and path-based
  DLL imports are unsupported in v1.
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
`GDALVersionInfo(b"RELEASE_NAME")`. The Linux-produced Windows bundle
contains 59 DLLs (53 renamed, 54 LIEF rebuilds, 5 unchanged including
signed redistributable/ODBC DLLs). A separate shorter-name real Windows
bundle contains 59 DLLs (1 renamed, 5 in-place edits, 54 unchanged).
Both passed standalone check, and the suffix bundle's 59 PE images were
also inspected using LLVM objdump outside the bundler. Native Windows
loading and every hosted CI matrix leg remain required **before release**;
these have not yet been run locally or published to GitHub.

The Linux/arm64 container also staged the 69-library renamed Linux/arm64
GDAL closure, checked it, and loaded it with Python ctypes from `/`,
returning `3.13.3`. The complete macOS-host cached-package suffix run measured:

| RID | Bundled | Renamed | PE in-place | PE LIEF rebuild | Mach-O signed |
|---|---:|---:|---:|---:|---:|
| linux-x64 | 69 | 68 | — | — | — |
| linux-arm64 | 69 | 68 | — | — | — |
| osx-x64 | 74 | 73 | — | — | 74 |
| osx-arm64 | 70 | 69 | — | — | 70 |
| win-x64 | 59 | 53 | 0 | 54 | — |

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

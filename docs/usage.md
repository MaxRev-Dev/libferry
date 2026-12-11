# Using libferry

## Build and install

The workspace pins Rust 1.100.1 in `rust-toolchain.toml`. On macOS with
Homebrew rustup, add the toolchain to PATH if necessary:

```sh
export PATH="/opt/homebrew/opt/rustup/bin:$PATH"
cargo build --workspace --locked
cargo test --workspace --locked
cargo install --locked --path crates/libferry-cli
```

If `rustc +stable --version` reports exactly 1.100.1 but the numeric
toolchain is not registered, `export RUSTUP_TOOLCHAIN=stable` uses that
installation. LIEF 1.0.0 downloads its ordinary precompiled static library;
`LIEF_RUST_PRECOMPILED` may point to an existing compatible local installation.
The resulting CLI is not a fully static executable.

## CLI and library

Start with the [30-second example](../README.md#30-second-example).
Specify the target RID explicitly on each plan and check. Plan discovers the
closure from ordered roots without executing binaries or using ambient loader
paths. The saved JSON is deterministic and includes original SHA-256 digests,
destinations, dependency decisions, edits and signing actions. It refers to
absolute paths on the planning filesystem; apply does not re-resolve.

Apply writes into a temporary sibling directory, verifies edits and closure,
then publishes the new directory. The output and plan file must not already
exist, their parent must exist, and neither may overlap source directories.
Check is read-only, independent of a plan or original search roots. It exits
nonzero for errors; `check --json` returns structured findings. Use
`--help` on each subcommand.

Every supported host can target any of `linux-x64`, `linux-arm64`,
`osx-x64`, `osx-arm64`, and `win-x64`. For example, on a Linux or macOS
host with a trusted Windows SDK and VC redistributable directory:

```sh
libferry plan --target win-x64 --seed "$SDK/gdal.dll" \
  --search-root "$SDK" --redist-root "$VC_REDIST" \
  --rename suffix --suffix=-maxrev --output "$WORK/win" \
  --plan-file "$WORK/win.json"
libferry apply --plan-file "$WORK/win.json"
libferry check --target win-x64 --output "$WORK/win"
```

Suffix rename inserts a fixed hyphenated string before the ABI version or
extension; hash rename inserts a hyphen and the first 16 lowercase hex
characters of the **original** SHA-256. Public seeds, explicit plugins,
VC runtime names, unchanged signed PE names and `--keep GLOB` matches are
preserved. Default rename is `none` except in the JNI preset.

For library callers, add the source crate as a path dependency
(`libferry = { path = "/path/to/libferry/crates/libferry" }`). The Rust API
owns discovery, planning, editing, policy and verification; the CLI is only
an argument adapter. For example:

```rust
use libferry::{CheckReport, Config, Plan, Result, apply, check, plan};
use libferry::config::{ConfigPatch, Preset};
use std::path::{Path, PathBuf};

fn stage(toml: &str, config_dir: &Path) -> Result<Plan> {
    let input = ConfigPatch::from_toml(toml, config_dir)?;
    let config = Config::merge(&Preset::flat()?, Some(input),
                               ConfigPatch::default(), config_dir)?;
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

Both operation failures and check findings carry structured diagnostics;
inspect `CheckReport.success` as well as its findings.
`Plan::to_json`, `Plan::from_json` and `Plan::save` expose the same saved
plan format as the CLI. See the [API/CLI contract](../specs/001-libferry-v1/contracts/api-cli.md).

## Presets and config

Use `--preset nuget`, `jni`, `macos-app`, `appdir`, or `flat` on both
plan and check (a path selects a custom preset). Strict TOML schema v1
merges preset → config file → explicit CLI flags; scalar/list values replace
and tables merge. Config paths resolve relative to that file; no templating
or implicit environment lookup. The [config contract](../specs/001-libferry-v1/contracts/config.md)
lists all fields.

For NuGet staging, a config file can declare explicit resource and plugin
mappings. Destinations are relative to the bundle root, not the preset's
data/plugin directory. For example, `extras.toml`:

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

Supply the same extra mappings at check time: data is copied unchanged and
native plugin extras are additional public seeds, recursively resolved.
Use the JNI preset for a jar's native directory, the macOS app preset for
Contents/MacOS and Frameworks, and AppDir for usr/bin and usr/lib. Add
Info.plist, resources or AppRun as explicit extras; build the archive
yourself. To use a custom preset, save the following as `custom.toml` and
pass `--preset "$WORK/custom.toml"` instead of `--preset nuget`:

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

## Supported edit limits

- ELF targets are glibc only (default minimum 2.35); no host library lookup.
  Paths use explicit mappings and `$ORIGIN` rather than guessing distribution
  values for `$LIB` or `$PLATFORM`. GLIBCXX, CXXABI, GCC and other non-GLIBC
  runtime version compatibility remains the caller's responsibility.
  See [policy provenance](policies.md).
- PE uses case-insensitive names and a flat loading directory. VC runtime
  DLLs come from explicit roots. Forwarded export targets, including ordinal
  forwards, are treated as required dependencies; supply them via search roots
  if a DLL forwards to a non-system DLL. The same system policy applies to them.
  Fitting import, delay-import, forwarder and renamed export identity names
  are patched in place; longer names use a single read-only `.dllname`
  section or existing read-only section padding, then a supported LIEF
  rebuild as the last resort. Longer delay imports and forwarders require
  direct placement (not a rebuild). Bound tables, old-style VA/bound delay
  imports, managed PE, path-based DLL imports and non-ASCII edited PE names are
  unsupported. Signed edits require `--allow-pe-signature-loss`; unchanged
  signed PE files are copied byte-identically. There is no Authenticode
  re-signing.
- Mach-O selects one thin slice. For `@executable_path` references from a
  library-only seed, provide `executable_context`; map target absolute
  paths using `path_mappings`. Direct `@loader_path` references use the
  loaded file's directory. The default style uses `@loader_path`; optional
  layout `macho_identity_style = "rpath"` uses `@rpath` and relative
  LC_RPATH. Absent weak imports warn. Edits/signing need sufficient
  load-command space (use padded inputs). Modified, unsigned or invalidly
  signed images are ad-hoc signed and verified via apple-codesign, not
  native utilities.
  This checks embedded CodeDirectory integrity, not Developer-ID trust,
  notarization or whole-app resource sealing.
- Destination collision checks follow the target: Windows and macOS names
  are case-insensitive; Linux names are case-sensitive. The staging
  filesystem must still support the chosen distinct filenames.
- Bundle publication uses an atomic no-replace rename on Linux and macOS.
  On Windows, the final existing-output check and directory rename are
  separate operations; do not concurrently create the same output path.
- Dynamic runtime-generated loader names cannot be discovered statically;
  supply those entry/plugin seeds explicitly. Native loading is a separate
  test of trusted binaries; standalone check is not proof of runtime behavior.

## Local and CI validation

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked -- --nocapture
cargo build --workspace --locked
```

For Linux arm64 on macOS, use Docker with serial builds to limit LIEF link
memory. This example mounts only the project; optional GDAL cache tests skip
unless the cache is mounted read-only as described below.

```sh
docker run --rm --platform linux/arm64 -v "$PWD:/work" -w /work \
  -e CARGO_HOME=/work/target/linux-cargo \
  -e CARGO_TARGET_DIR=/work/target/linux-target rust:1-bookworm \
  cargo test --workspace --locked -j1 -- --nocapture
```

CI uses all five matching native runners. The tiny committed trusted
fixtures need no generator at test time; regenerate with Zig 0.15.2
and lipo (`crates/libferry/tests/fixtures/build.sh`). Tests include
cross-format static preparation, relocated native fixture loads, bad edits,
drift, unsafe destinations, identity mismatch and preset layouts/extras.

The optional real GDAL tests read cached NuGet version **3.13.3.580**
from `~/.nuget/packages/maxrev.gdal.*runtime*/3.13.3.580/runtimes/RID/native`
for all five RIDs. The test output explicitly reports absent cache skips
when run with `--nocapture`. In Docker mount
`-v "$HOME/.nuget/packages:/root/.nuget/packages:ro"` before the image.
The cached Windows package lacks `vcomp140.dll`; if available, set
`LIBFERRY_TEST_REDIST_ROOT` to a separate trusted x64 VC redistributable
directory (mount it read-only in Docker). Otherwise the test checks the
required missing-import refusal and skips the full Windows closure.
Windows CI obtains the pinned GDAL fixture and the redist from Visual
Studio, then loads the bundled GDAL DLL. Never modify the cache.

### Compare GDAL staging against package output

Using the developer-only Python LIEF tool (no input download or writes):

```sh
python3 -m venv target/compare-venv
target/compare-venv/bin/pip install lief
target/compare-venv/bin/python scripts/compare-gdal.py \
  "$WORK/nuget-moved/runtimes/linux-arm64/native" "$SDK"
```

Both arguments are the actual native directories, not archive files or
whole package roots. On Windows use the venv's `Scripts/python.exe`.
The script compares relative file lists (including resources), matches exact
names or the known `-maxrev` rename, and compares matched native binaries'
DT_NEEDED/SONAME, Mach-O dylib load commands/install IDs by architecture,
and PE normal/delay imports/export identities. It reports suffix changes
by kind and other differences by name; it is a comparison, not a parity
assertion, byte-content comparison or replacement for `libferry check`.

For GDAL packaging, seed the GDAL entry and all four SWIG wrappers so their
public names stay unchanged; keep `libgomp.so.*` on Linux. Map the nested
`proj.db` as above. For CLI smoke tests stage trusted `gdalinfo` and
`gdalsrsinfo` as additional executable seeds. For macOS, if a tool needs
an abbreviated build-time name like `@rpath/libproj.25.dylib`, supply a
separate search root with the native libraries and the matching symlink
alias (never change the cached package).

Run the existing gdal.netcore smoke tests on a matching native runner:

- Linux x64/arm64, from the gdal.netcore checkout (binutils and Python
  available): `EXPECTED_PROJ_VERSION=9.8.1 bash unix/unique-native-names.sh smoke "$NATIVE" "$TOOLS" "$PROJ_DATA"`.
- macOS x64/arm64 (Xcode developer tools and Python):
  `EXPECTED_PROJ_VERSION=9.8.1 bash osx/unique-native-names.sh smoke "$NATIVE" "$TOOLS" "$PROJ_DATA"`.
  For both commands, set the expected PROJ version to the supplied build's
  version (9.8.1 for this cache). `NATIVE` and `TOOLS` may be the same
  staged directory; `PROJ_DATA` is the directory containing proj.db.
- Windows x64: rebuild the local NuGet packages using the staged native
  directory and select those packages in the upstream test projects, as in
  its CI. Run
  `dotnet test tests/MaxRev.Gdal.Core.Tests.XUnit/MaxRev.Gdal.Core.Tests.XUnit.csproj --filter "FullyQualifiedName~BinaryLoadingTests"`.
  Use an isolated consumer, not the cached package directory. This includes
  `Windows_LoadsUniquelyNamedBundledDlls` and projection/registration smoke
  cases. The same full xUnit project contains Linux/macOS
  `UniqueNativeNamesTests` for packaged managed consumers.

### Local GDAL evidence

Earlier local runs verified native GDAL 3.13.3 loads from moved Linux/arm64
and macOS/arm64 suffix bundles and native `codesign -v` for individual
dylibs. The PE correction produced a 59-DLL closure: all 59 outputs from
macOS and Linux/arm64 were byte-identical to the upstream C#
`PeImportRenamer.cs` with the same rename decisions. The 54 edited DLLs
used the appended section (28,160 total extra bytes, about 0.028%);
five original signed VC/ODBC files remained unchanged. The missing
`vcomp140.dll` came from the official x64 VC redist 14.44.35211, SHA-256
`55aba23cdcd6484fbb06f4155b8ca75adfce7a881f10afd0c49457165e677164`,
not a committed binary.

The NuGet comparison in Phase 7 (LIEF Python 1.0.0, version 3.13.3.580
baseline) found these grouped differences:

| RID | Package / output files | Suffix-renamed files | Metadata suffix replacements | Other differences |
|---|---:|---:|---|---|
| linux-arm64 | 74 / 74 | 67 | 133 DT_NEEDED, 67 SONAME | None |
| osx-arm64 | 76 / 76 | 70 | 217 load names, 70 install IDs | 5 public install IDs normalized: GDAL ABI filename and 4 wrappers changed from @rpath to @loader_path |
| win-x64 | 70 / 64 | 53 | 112 normal imports, 53 export identities | 7 VC runtime files outside the static closure omitted, required vcomp140.dll added |

Each output includes a nested proj.db; no unexplained matched dependency
changes. Windows reference-only files were concrt140.dll, msvcp140_1.dll,
msvcp140_2.dll, msvcp140_atomic_wait.dll, msvcp140_codecvt_ids.dll,
vccorlib140.dll and vcruntime140_threads.dll. The Windows output passed
standalone check but native loading is pending.

The upstream `unique-native-names.sh smoke` scripts ran against fresh
libferry-staged and moved NuGet-preset bundles of the cached runtime plus
the two cached CLI tools: Linux arm64 Docker and macOS arm64 native passed.
Both loaded GDAL 3.13.3 with 214 drivers and only bundled PROJ 9.8.1,
ran `gdalinfo --version` and resolved EPSG:4326 with `gdalsrsinfo`.
The Linux smoke loaded 70 bundled libraries; macOS loaded 72 dylibs.

Earlier moved preset tests staged 73 native + 1 data (Linux NuGet),
75 + 1 (macOS NuGet), 4 + 1 (.app and AppDir), 3 + 0 (JNI) and 3 + 1
(custom). Trusted fixture loads and the data-byte checks passed. Both
NuGet proj.db copies matched the original SHA-256
`757fb871cfd6192c3e246967e179873f8372f89fcd6cacc2878c895e86d1a194`.
The .app executable ran before verification of individual Mach-O signatures
outside the app resource-seal context; no app-wide seal is provided.

## Release

After all native CI jobs pass on the reviewed commit, manually dispatch
[release.yml](../.github/workflows/release.yml). It builds locked release
CLI binaries on all five native runners with ordinary lief-build download
and CI cache. Each artifact `libferry-RID` contains
`libferry-RID.tar.gz` (the executable, both project license texts, third-party
licenses/notices and policy provenance) and `libferry-RID.tar.gz.sha256`.
Verify the checksum with `sha256sum -c` or `shasum -a 256 -c` before
extracting. Refresh the dependency license inventory when the lockfile or
linked native dependencies change. No crates.io, Homebrew or automatic
GitHub release publication; release requires maintainer approval.

### Final local v1 gates

| Host | fmt | Clippy (warnings denied) | Tests | Locked build |
|---|---|---|---|---|
| macOS arm64, Rust 1.100.1 | pass | pass | 62 passed, 0 failed | pass |
| Linux arm64 Docker, Rust 1.100.1, `-j1` | pass | pass | 62 passed, 0 failed | pass |

Both hosts mounted/read all five cached GDAL runtimes and used the separate
trusted VC redist root; there were no optional GDAL package or full-closure
skips. Native-only tests still select the matching host (e.g. ELF
load tests skip on macOS and Windows loading is compiled for Windows).
The quickstart verified repeat plans byte-identical, flat/suffix/hash
and keep decisions, moved ELF native loads with original roots removed,
existing-output and stale-source refusals, missing dependency failure,
cross-format tests, all presets and the comparisons above. Docker
actionlint 1.7.11 accepted both CI and release workflows.

The local osx-arm64 release dry run built the locked optimized CLI and
executed the same packaging step as the workflow. The artifact
`libferry-osx-arm64` contains `libferry-osx-arm64.tar.gz` and
`libferry-osx-arm64.tar.gz.sha256`. Its archive SHA-256 was:

```text
c4304cd9c29de30cc0f912e4f3017e70b4c26516de94e65651bef52f2f8a5325
```

Checksum verification, extraction, `libferry --version` (0.1.0) and
byte comparisons of the included project licenses, third-party notices
and policy provenance/license files passed. The extracted CLI's SHA-256
was `5a28212bc28d889d2ab5ab5d58701e293459afed9ab2ed2f5b9035dd48780b39`.

The final YAGNI sweep removed a redundant private ELF-only dispatch
guard, duplicate Mach-O executable-context fallback and repeated PE VC
runtime lookup (8 net Rust lines removed). Existing schema fields remain
because they are part of the specified configuration/plan contract.
The library has 4,614 Rust source and 2,714 Rust integration-test lines;
the CLI has 254 source and 275 test lines (excluding fixture data and
generator).

**Pending before the first release:** this repository has no remote yet.
Run all five hosted CI jobs, including native Windows LoadLibrary for the
PE edit paths and real GDAL; run the upstream smoke on native Linux x64,
macOS x64 and Windows x64; run the manually dispatched release workflow
on all five native runners and verify all produced archives and their
notices/checksums (only osx-arm64 has a local dry run); obtain maintainer
approval before publishing.

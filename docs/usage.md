# Using libferry

## Build and install

Install Rust via [rustup](https://rustup.rs/); the pinned toolchain in
`rust-toolchain.toml` is selected automatically:

```sh
cargo build --workspace --locked
cargo test --workspace --locked
cargo install --locked --path crates/libferry-cli
```

LIEF 1.0.0 downloads its ordinary precompiled static library;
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
  --rename suffix --suffix=-vendor --output "$WORK/win" \
  --plan-file "$WORK/win.json"
libferry apply --plan-file "$WORK/win.json"
libferry check --target win-x64 --output "$WORK/win"
```

The CLI implies suffix mode when `--suffix` is supplied without `--rename`; a suffix with another mode is an error. Suffix rename inserts a fixed hyphenated string before the ABI version or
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
call `CheckReport::success()` and inspect its findings.
`Plan::to_json`, `Plan::from_json` and `Plan::save` expose the same saved
plan format as the CLI. `Plan::save` refuses to overwrite an existing path.

### Saved plan reference

Schema v1 records `schema_version`, target RID, output root and effective
configuration. Each file records its absolute source path and SHA-256,
output-relative destination, kind and role, resolved imports (bundled, system
or missing weak), binary edits, PE editing method and fallback reason when
applicable, and whether ad-hoc signing is needed. The warnings array preserves
planning diagnostics. Inspect the decisions before applying; apply accepts
the plan without overrides and refuses stale sources or invalid edits.

## Presets and config

Use `--preset nuget`, `jni`, `macos-app`, `appdir`, or `flat` on both
plan and check (a path selects a custom preset). Strict TOML schema v1
merges preset → config file → explicit CLI flags; scalar/list values replace
and tables merge. Config paths resolve relative to that file; no templating
or implicit environment lookup.

### Config reference

| Field | Meaning |
|---|---|
| `schema_version` | Required integer `1` |
| `target`, `output` | Required target RID and output directory (may be supplied on the CLI) |
| `seeds` | Array of tables with `path`, optional `role` (library/executable/plugin) and output-relative `destination` |
| `search_roots`, `redist_roots` | Ordered host directories containing target libraries and VC redistributables |
| `path_mappings` | Array of tables with target-absolute `target_prefix` and `host_root` |
| `executable_context` | Explicit target entry executable when resolving Mach-O `@executable_path` |
| `policy` | `ids`, `include` and `exclude` basename globs, `glibc_floor` (default `"2.35"`); hard exclusions cannot be overridden |
| `rename` | `mode` (none/suffix/hash), `suffix` (required only for suffix mode), `keep` basename globs |
| `layout` | Literal output-relative `library_dir`, `executable_dir`, `plugin_dir`, `data_dir`; `macho_identity_style` (loader_relative/rpath) |
| `allow_pe_signature_loss` | Boolean, false by default; consent to removing Authenticode signatures |
| `allow_macho_signature_loss` | Boolean, false by default; consent to replacing significant Mach-O signatures; also `--allow-macho-signature-loss` on `plan` |
| `extras` | Array of tables with `source`, `kind` (data/plugin) and output-relative `destination`; data sources may be non-empty directories, recursively expanded and sorted by destination, including hidden files; symlinks are rejected. Plugin sources must be files |

For CLI arguments see `libferry plan --help`, `libferry apply --help` and
`libferry check --help`. Exit codes are 0 for success, 1 for operation or
check failures, and 2 for invalid arguments or configuration.

For NuGet staging, a config file can declare explicit resource and plugin
mappings. Destinations are relative to the bundle root, not the preset's
data/plugin directory. For example, `extras.toml`:

```toml
schema_version = 1
[[extras]]
source = "/absolute/sdk/resources/proj.db"
kind = "data"
destination = "runtimes/linux-arm64/native/resources/proj.db"
```

```sh
libferry plan --target linux-arm64 --preset nuget --config "$WORK/extras.toml" \
  --seed "$SDK/libgdal.so.39" --search-root "$SDK" \
  --rename suffix --suffix=-vendor --keep 'libgomp.so.*' \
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

- libferry disables LIEF's process-wide logging; errors are reported through
  libferry diagnostics and re-parse verification.
- ELF targets are glibc only (default minimum 2.35); no host library lookup.
  Paths use explicit mappings and `$ORIGIN` rather than guessing distribution
  values for `$LIB` or `$PLATFORM`. GLIBCXX and CXXABI requirements above the
  reviewed floors produce warnings; GCC and other runtime compatibility remains
  the caller's responsibility.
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
  loaded file's directory. The default `loader_relative` style uses `@loader_path`; optional
  layout `macho_identity_style = "rpath"` uses `@rpath` and relative
  LC_RPATH. Absent weak imports warn. Edits/signing need sufficient
  load-command space (for example, link with `-Wl,-headerpad,0x1000`). Modified, unsigned or invalidly
  signed images are ad-hoc signed and verified via apple-codesign, not
  native utilities. Replacing a non-ad-hoc signature, or one containing a CMS
  blob or entitlements, requires `allow_macho_signature_loss = true` or
  `--allow-macho-signature-loss` on `plan`.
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

To test Linux arm64 using Docker on macOS, use serial builds to limit LIEF link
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

The real GDAL integration tests read cached NuGet version **3.13.3.580**
(or the version specified by `GDAL_VERSION`)
from `~/.nuget/packages/maxrev.gdal.*runtime*/3.13.3.580/runtimes/RID/native`
for all five RIDs. The test output explicitly reports absent cache skips
when run with `--nocapture`. In Docker mount
`-v "$HOME/.nuget/packages:/root/.nuget/packages:ro"` before the image.
The cached Windows package lacks `vcomp140.dll`; if available, set
`LIBFERRY_TEST_REDIST_ROOT` to a separate trusted x64 VC redistributable
directory (mount it read-only in Docker). Otherwise the test checks the
required missing-import refusal and skips the full Windows closure.
CI downloads and verifies the matching runtime package and the signed PE
fixture, sets `LIBFERRY_TEST_RID` to the matrix target, and requires real
fixtures with `LIBFERRY_REQUIRE_REAL=1` (missing fixtures fail instead of
skipping). Windows CI also supplies the VC redistributable and loads the
bundled GDAL DLL.

For optional read-only package comparisons, install Python LIEF and run
`python scripts/compare-gdal.py OUTPUT_NATIVE_DIR PACKAGE_NATIVE_DIR`.
The script matches names and expected suffix renames, compares native
dependency and identity metadata, and reports file-list differences.
It exits 1 on unexpected differences; use `--allow-differences` for
informational comparisons. It does not compare resource contents or replace
`libferry check`. Use `--suffix` for a non-default rename suffix.

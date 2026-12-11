# Quickstart and validation guide (post-implementation)

This runbook uses the implemented v1 workspace. Use only trusted fixtures
in load tests. See [usage](../../docs/usage.md) for local evidence and
pending first-release gates.

## Build

Rust stable 1.100.1 is installed via Homebrew rustup on macOS. If missing from PATH:

```sh
export PATH="/opt/homebrew/opt/rustup/bin:$PATH"
cargo --version
cargo build --workspace --locked
cargo test --workspace --locked
```

The workspace pins Rust 1.100.1. Use ordinary lief-build download (CI caches
build dependencies/output); if the developer already has LIEF locally,
LIEF_RUST_PRECOMPILED is an optional environment override, not a setup script.
Linux arm64 local Docker path:

```sh
docker run --rm --platform linux/arm64 -v "$PWD:/work" -w /work \
  -e CARGO_HOME=/work/target/linux-cargo \
  -e CARGO_TARGET_DIR=/work/target/linux-target rust:1-bookworm \
  cargo test -p libferry --locked -j1 --test elf --test rename
```

CI runs on
native Linux x64/arm64, macOS arm64/x64 and Windows x64.

## Core, rename, check

The single fixture generator at crates/libferry/tests/fixtures/build.sh
produces small trusted ELF/PE/Mach-O binaries once (zig cc cross targets,
lipo for fat input); normal tests use committed fixtures. With
target/debug/libferry on PATH:

```sh
FIXTURE="$PWD/crates/libferry/tests/fixtures/binaries/linux-arm64"
WORK="$(mktemp -d)"
libferry plan --target linux-arm64 --seed "$FIXTURE/liba.so" \
  --search-root "$FIXTURE" --output "$WORK/bundle" --plan-file "$WORK/plan.json"
libferry apply --plan-file "$WORK/plan.json"
mv "$WORK/bundle" "$WORK/moved"
libferry check --target linux-arm64 --output "$WORK/moved"
```

Expect A/B/C, excluded system edge, relative paths and no input edits. Repeat
plan before apply to compare bytes; apply with drifted source or existing
output must fail (copy the fixture before deliberately changing a source).
Repeat with new output + --rename suffix --suffix=-maxrev,
then --rename hash and --keep; actual filenames/references/identity must agree.
Run cargo test -p libferry --locked --test elf --test rename; run the ELF load fixture
on Linux (native CI or local Docker), with no original search roots.
Delete a required dependency and check failure.

## Cross-format and real binaries

cargo test -p libferry --locked --test pe --test macho --test gdal -- --nocapture. Exercise PE
normal/delay imports, in-place/fallback, Windows native load and signed
refusal/consent using available signed cached fixture; Mach-O signing,
fat input selection for requested architecture and native selected output
load. Foreign-host preparation needs no loader; matching native CI runs load.

Optional cached GDAL paths: ~/.nuget/packages/maxrev.gdal.*runtime*/3.13.3.580
(linuxruntime.minimal.{x64,arm64}, macosruntime.minimal.{x64,arm64},
windowsruntime.minimal), each runtimes/RID/native. Tests copy selected files
to temp; if package absent, emit skip message (visible with --nocapture). No fixture acquisition manifest.

## Presets and extras

cargo test -p libferry --locked --test presets; exercise four built-ins and custom
data preset. Pass --preset NAME --config FILE, with explicit plugin and data
mappings, then apply and check with matching config and actual output.
Use new output for every plan; verify literal layout, plugin closure and
exact data bytes. Archive creation belongs to consumer.

## GDAL comparison and release

When maintainer supplies a libferry output and reference package native
directory, run scripts/compare-gdal.py OUTPUT PACKAGE (Python LIEF required
for this developer tool only). Read file list and dependency name diffs;
explain intended rename/layout differences. Run existing gdal.netcore
native load/smoke tests for each available RID as described in docs/usage.md.
No upstream checkout/build pinning or automated real-input gate.

Run cargo fmt --all --check, cargo clippy --workspace --all-targets --locked
-- -D warnings, cargo test --workspace --locked, cargo build --workspace --locked.
Confirm native CI loads pass
and five CLI release artifacts have checksums, both licenses and notices.
Never publish without maintainer approval.

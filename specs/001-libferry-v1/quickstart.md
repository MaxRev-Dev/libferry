# Quickstart and validation guide (post-implementation)

This is a future runbook, not a claim that the commands currently work. Use
the final CLI contract and tested fixture manifests. Never mutate cached
packages or run unknown input binaries.

## Build prerequisites

- macOS arm64 currently lacks Rust. Install rustup/stable, use the pinned
  rust-toolchain.toml once setup establishes compatible dependencies. Docker
  alternative: build ci/Dockerfile (pinned Rust bookworm) for Linux arm64/x64;
  mount fixtures read-only and new output in writable temp dirs.
- Prepare pinned LIEF artifacts per ci/lief-artifacts.toml with
  ci/prepare-lief.py; set LIEF_RUST_PRECOMPILED as documented by preparation.
- Run from repo root: cargo fmt --all -- --check; cargo clippy --workspace
  --all-targets --locked -- -D warnings; cargo test --workspace --locked;
  cargo build --workspace --locked --release. Installed/development executable
  is target/release/libferry (libferry.exe on Windows).

## US1 flat ELF

Use the helper fixture recipe in crates/libferry/tests/fixtures/ to build
trusted A→B→C Linux-arm64 binaries plus system dependency with build RUNPATH.
Let FIXTURE point to that directory, WORK to a new temporary parent outside it.
In a POSIX shell with libferry on PATH:

```sh
libferry plan --target linux-arm64 --seed "$FIXTURE/liba.so" \
  --search-root "$FIXTURE" --output "$WORK/bundle" --plan-file "$WORK/plan.json"
libferry plan --target linux-arm64 --seed "$FIXTURE/liba.so" \
  --search-root "$FIXTURE" --output "$WORK/bundle" --plan-file "$WORK/repeat.json"
cmp "$WORK/plan.json" "$WORK/repeat.json"
libferry apply --plan-file "$WORK/plan.json"
mv "$WORK/bundle" "$WORK/moved"
libferry check --target linux-arm64 --output "$WORK/moved" --json
```

Expect A/B/C (no system copy), same plan bytes, valid relative lookups,
success=true. Run cargo test -p libferry --test flat_elf inside target Linux
Docker at floor, use fixture load harness without LD_LIBRARY_PATH or original
roots. Negative tests delete C, insert excluded fixture, exceed floor,
change source after planning, collide names and reject existing output:
nonzero with specific finding, source bytes unchanged.

## US2 rename

Repeat in a new absent output directory with --rename suffix --suffix=-maxrev,
then --rename hash, keeping a selected dependency using --keep. Public seed
unchanged; verify planned filenames/needed/SONAME/version filename changes
and native load. cargo test -p libferry --test rename. PE/Mach-O cases become
available in US3 tests, including explicit signed PE refusal/consent.

## US3 any host and real packages

Confirmed cache at ~/.nuget/packages/maxrev.gdal.*runtime*/3.13.3.580:
linuxruntime.minimal.{x64,arm64}, macosruntime.minimal.{x64,arm64},
windowsruntime.minimal; each contains runtimes/<rid>/native. Fixture
manifest pins package checksums and expected roles; point test harness at
cache (or CI restored verified equivalent) via LIBFERRY_GDAL_CACHE.
Copy binaries into isolated fixtures and use their explicit roots. US3 tests
validate native closure only; explicit data mapping is tested in US4. Run
cargo test -p libferry --test cross_target --test pe --test macho
--test gdal_cache on each host. Expect successful stages/checks of five
RIDs, matching semantic plans across hosts (host paths may differ); thin
selection/fat two-slice checks, invalid signatures detected. Test Windows
load on Windows CI and macOS load/signature on native x64/arm64; Linux
load in x64/arm64 Docker at glibc floor. Structural success alone insufficient.

## US4 presets and explicit extras

cargo test -p libferry --test presets exercises flat, nuget, jni,
macos-app, appdir and custom preset. For each use a matching target,
--preset NAME, config with explicit extra mappings and a new absent
--output directory; plan/apply/check with same effective config. Assert
native lib layout/disk names, relative paths, plugin closure and exact
proj.db/data digests. Move bundle and repeat check. A consumer packages
the staged directory (libferry does not build jar/nupkg/image/seal).

## Full v1 acceptance / release

Obtain immutable vcpkg/GDAL/PROJ build outputs and matching legacy package
manifests for all five RIDs from the maintainer or regenerate using the
existing upstream pipeline. Pin inputs in ci/fixtures.toml and document
exact upstream commit/build flags. Configure target-specific roots,
-maxrev suffix, keep-patterns for gdal/wrap/libgomp and VC redist, native
extras/PROJ data and policy differences per research. Run cargo test -p
libferry --test gdal_build_parity plus ci/gdal/linux.sh, macos.sh or
windows.ps1 on respective native target. Compare native file lists and all
import/needed/self-identity entries; record and review any differences.
Existing gdal.netcore load/smoke tests must pass (see plan/research for names).
If build outputs or matching native runners unavailable, mark that gate
failed/blocked, not skipped. Cached older packages alone are insufficient.

Review fmt/clippy/tests/matrix, exact release artifact checksums, dual licenses,
third-party notices (LIEF and policy sources) and runtime dependency audit.
Confirm offline/prepared LIEF build and documented reproduction steps
before release. No publish until authorized.
